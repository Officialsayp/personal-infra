"""Offline-only H3/H4. Actual process deaths, real OpenSSL, pinned pure verifiers."""
import copy
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import h34_fixture as fixture
import h34_evidence as h4
import rehearse_h34 as labmod

PINS = os.environ.get("H34_PINNED_VERIFIERS")


@unittest.skipUnless(PINS and shutil.which("openssl") and os.geteuid() != 0,
                     "Run explicitly with reviewed H34_PINNED_VERIFIERS; no downloads in CI")
class LabTests(unittest.TestCase):
    def setUp(self):
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        self.lab, self.sha = labmod.prepare(Path(PINS))
        self.addCleanup(shutil.rmtree, self.lab)
        self.ops = labmod.operations()
        self.root = self.lab / "root"

    def cli(self, action, point=None, extra=()):
        env = dict(os.environ)
        env.pop("H34_TEST_KILL", None)
        if point:
            env["H34_TEST_KILL"] = point
        ret = subprocess.run([sys.executable, "-B", str(SCRIPTS / "rehearse_h34.py"), action,
                              "--lab", str(self.lab), "--manifest-sha", self.sha, *extra],
                             env=env, capture_output=True, timeout=30)
        if point:
            self.assertEqual(ret.returncode, -signal.SIGKILL, ret.stdout + ret.stderr)
        return ret

    def success(self, action):
        ret = self.cli(action)
        self.assertEqual(ret.returncode, 0, ret.stdout + ret.stderr)
        return json.loads(ret.stdout)

    def rejected(self, action="resume"):
        ret = self.cli(action)
        self.assertEqual(ret.returncode, 1, ret.stdout + ret.stderr)
        self.assertEqual(json.loads(ret.stdout)["result"], "REFUSED")

    def test_success_and_idempotent_rollback(self):
        self.assertEqual(self.success("resume")["result"], "REHEARSED")
        self.assertEqual(self.success("resume")["result"], "REHEARSED")
        self.assertEqual(self.success("rollback")["result"], "ROLLED_BACK")
        self.assertEqual(self.success("rollback")["result"], "ROLLED_BACK")
        self.rejected()
        self.assertEqual((self.root / "etc/nginx/mime.types").read_bytes(),
                         b"# unrelated package file\n")

    def test_real_kill_at_each_forward_and_reverse_boundary(self):
        # One lab, every op in both directions. Each successive invocation
        # reconciles the previous process death against durable intent + inode.
        for direction, action, indexes in (
                ("forward", "resume", range(len(self.ops))),
                ("rollback", "rollback", reversed(range(len(self.ops))))):
            for i in indexes:
                for boundary in ("intent", "renamed", "result"):
                    with self.subTest(direction=direction, index=i, boundary=boundary):
                        self.cli(action, f"{boundary}:{direction}:{i}")
            self.assertEqual(self.success(action)["result"],
                             "REHEARSED" if direction == "forward" else "ROLLED_BACK")

    def test_kill_before_journal_atomic_rename(self):
        self.cli("resume", "journal-temp:intent:forward:0")
        status = self.success("status")
        self.assertEqual(status["cursor"], 0)
        self.assertIsNone(status["pending"])
        self.assertEqual(self.success("resume")["result"], "REHEARSED")
        self.cli("rollback", "journal-temp:result:rollback:21")
        self.assertEqual(self.success("rollback")["result"], "ROLLED_BACK")

    def test_single_release_and_single_current_rollback(self):
        # After only first release, and before the second release.
        self.cli("resume", "renamed:forward:16")
        self.assertTrue((self.root / fixture.SAY_DIR).is_dir())
        self.assertFalse((self.root / fixture.ZOL_DIR).exists())
        self.assertFalse(self.success("status")["service_start_allowed"])
        # Resume to one current (both release verifiers already ran).
        self.cli("resume", "renamed:forward:20")
        self.assertTrue((self.root / "var/www/maxzolotoy/current").is_symlink())
        self.assertFalse((self.root / "var/www/zolotoy-dev-production/current").exists())
        self.assertEqual(self.success("rollback")["result"], "ROLLED_BACK")
        self.assertFalse((self.root / fixture.SAY_DIR).exists())
        self.assertFalse((self.root / fixture.ZOL_DIR).exists())

    def test_rollback_aborts_pending_unmoved_intent(self):
        self.cli("resume", "intent:forward:0")
        self.assertEqual(self.success("rollback")["result"], "ROLLED_BACK")

    def test_stale_journal_and_tamper(self):
        old = (self.lab / "journal.json").read_bytes()
        self.cli("resume", "result:forward:4")
        (self.lab / "journal.json").write_bytes(old)
        self.rejected()
        self.rejected("rollback")
        # No destructive compensation when history is stale.
        self.assertTrue((self.root / "etc/letsencrypt/archive/maxzolotoy.com").exists())

    def test_source_drift_refuses_resume_and_rollback(self):
        self.cli("resume", "result:forward:16")
        (self.lab / "source/web/saypix/llms.txt").write_bytes(b"tamper")
        self.rejected()
        self.rejected("rollback")
        self.assertTrue((self.root / fixture.SAY_DIR).exists())
        self.assertFalse((self.root / "var/www/maxzolotoy/current").exists())
        self.assertFalse((self.root / "var/www/zolotoy-dev-production/current").exists())

    def test_destination_tamper_refuses_rollback(self):
        self.success("resume")
        p = self.root / fixture.ZOL_DIR / "site/index.html"
        p.write_bytes(b"changed")
        self.rejected("rollback")
        self.assertEqual(p.read_bytes(), b"changed")

    def test_link_escape_and_parent_swap(self):
        link = self.lab / "pool/live-maxzolotoy.com/privkey.pem"
        link.unlink()
        sentinel = self.lab / "sentinel"
        sentinel.write_bytes(b"never touch")
        link.symlink_to(sentinel)
        self.rejected()
        self.assertEqual(sentinel.read_bytes(), b"never touch")
        link.unlink()
        link.symlink_to("../../archive/zolotoy.dev/privkey1.pem")
        self.rejected()
        parent = self.root / "etc/nginx"
        parent.rename(parent.with_name("nginx-old"))
        parent.symlink_to(self.lab / "pool")
        self.rejected()

    def test_hardlink_and_mode_drift(self):
        p = self.lab / "pool/saypix/llms.txt"
        p.chmod(0o666)
        self.rejected()
        p.chmod(0o644)
        os.link(p, self.lab / "outside-link")
        self.rejected()

    def test_unrelated_destination_and_concurrent_lock(self):
        with (self.lab / "lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.rejected()
        foreign = self.root / "etc/nginx/unreviewed.conf"
        foreign.write_bytes(b"foreign")
        self.rejected()
        self.assertEqual(foreign.read_bytes(), b"foreign")

    def test_wrong_role_and_manifest_identity(self):
        p = self.lab / "manifest.json"
        m = json.loads(p.read_bytes())
        m["ops"][16]["role"] = "zolotoyprod"
        p.write_bytes(labmod.encode(m))
        self.rejected()
        # Even with an explicitly supplied new digest, fixed allowlist refuses.
        self.sha = labmod.digest(p.read_bytes())
        self.rejected()

    def test_tls_wrong_key_san_chain_and_fullchain(self):
        name = "maxzolotoy.com"
        archive = self.lab / ("pool/archive-" + name)
        other = self.lab / "pool/archive-zolotoy.dev"
        ca = self.lab / "source/ca.pem"
        self.assertEqual(len(fixture.verify_tls(archive, ca, name)), 64)
        with self.assertRaises((ValueError, subprocess.SubprocessError)):
            fixture.verify_tls(archive, ca, "wrong.invalid")
        key = archive / "privkey1.pem"
        original = key.read_bytes()
        key.write_bytes((other / "privkey1.pem").read_bytes())
        with self.assertRaises((ValueError, subprocess.SubprocessError)):
            fixture.verify_tls(archive, ca, name)
        key.write_bytes(original)
        full = archive / "fullchain1.pem"
        full.write_bytes(b"wrong")
        with self.assertRaises((ValueError, subprocess.SubprocessError)):
            fixture.verify_tls(archive, ca, name)
        # Exact fullchain bytes but wrong trust chain must still fail OpenSSL.
        cert, chain = archive / "cert1.pem", archive / "chain1.pem"
        chain.write_bytes(ca.read_bytes())
        full.write_bytes(cert.read_bytes() + chain.read_bytes())
        with self.assertRaises((ValueError, subprocess.SubprocessError)):
            fixture.verify_tls(archive, ca, name)

    def test_h4_contract_exact_observations_and_incomplete_h3(self):
        contract = json.loads((self.lab / "source/h4-contract.json").read_text())
        observed = {"schema": 1, "scope": "synthetic-only", "release_ids": fixture.IDS,
                    "observations": copy.deepcopy(contract["probes"]),
                    "external_requests": 0, "live_pass": False}
        path = self.lab / "evidence.json"
        fixture.dump(path, observed)
        args = ("--evidence", str(path))
        self.assertNotEqual(self.cli("validate-evidence", extra=args).returncode, 0)
        self.success("resume")
        ret = self.cli("validate-evidence", extra=args)
        self.assertEqual(ret.returncode, 0, ret.stdout)
        self.assertEqual(json.loads(ret.stdout)["probes"], len(contract["probes"]))
        probe = next(iter(observed["observations"]))
        for key, value in (("peer_ip", h4.OLD), ("peer_ip", h4.EDGE), ("origin", "edge"),
                           ("status", 502), ("decoded_body_sha256", "0" * 64)):
            bad = copy.deepcopy(observed)
            bad["observations"][probe]["result"][key] = value
            with self.assertRaises(ValueError):
                h4.validate(contract, bad)
        for key, value in (("target_ip", h4.OLD), ("host_header", "wrong.example"),
                           ("sni", "wrong.example"), ("proxy", True), ("follow_redirects", True)):
            bad = copy.deepcopy(observed)
            bad["observations"][probe]["request"][key] = value
            with self.assertRaises(ValueError):
                h4.validate(contract, bad)
        bad = copy.deepcopy(observed)
        del bad["observations"][probe]
        with self.assertRaises(ValueError):
            h4.validate(contract, bad)
        bad = copy.deepcopy(observed)
        bad["live_pass"] = True
        with self.assertRaises(ValueError):
            h4.validate(contract, bad)
        for needle, field, value in (
                ("https:www.maxzolotoy.com:GET:/en/", "headers", {"location": "https://wrong.invalid/"}),
                ("https:maxzolotoy.com:GET:/ru/", "headers", {"strict-transport-security": "max-age=0"}),
                ("https:zolotoy.dev:GET:/_release", "decoded_body_sha256", "f" * 64),
                ("http:maxzolotoy.com:GET:/.well-known/acme-challenge", "decoded_body_sha256", "f" * 64)):
            bad = copy.deepcopy(observed)
            key = next(k for k in bad["observations"] if k.startswith(needle))
            bad["observations"][key]["result"][field] = value
            with self.assertRaises(ValueError):
                h4.validate(contract, bad)
        for field in ("tls_alert", "certificate_sha256", "chain_verified"):
            bad = copy.deepcopy(observed)
            key = next(k for k in bad["observations"] if k.startswith("https:origin.zolotoy.dev:"))
            bad["observations"][key]["result"][field] = "incorrect"
            with self.assertRaises(ValueError):
                h4.validate(contract, bad)


class EvidenceNoPinsTests(unittest.TestCase):
    def test_cannot_claim_live_acceptance(self):
        with self.assertRaises(ValueError):
            h4.validate({"scope": "live", "live_pass": True}, {})


if __name__ == "__main__":
    unittest.main()
