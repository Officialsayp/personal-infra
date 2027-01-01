import hashlib
import io
import json
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import recover_web_releases as web
import recovery_archive as recovery
import stage_hostkey_extras as extras


class HostkeySupplementalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/var/tmp")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.source = self.root / "source"
        self.source.mkdir(mode=0o700)
        self.target = self.root / "selected"
        self.files = {}
        self.links = {"etc/systemd/system/external.service": "/outside"}
        for site, (parent, _, suffix, required) in web.SITES.items():
            release = "a" * 40 if site == "saypix" else "b" * 40 + "-123456-1"
            target = "releases/" + release + suffix
            self.links[parent + "/current"] = target
            for name in required:
                self.files[f"{parent}/{target}/{name}"] = (b"synthetic", 0o644)
            if site == "zolotoy":
                self.frontend = f"{parent}/releases/{release}"
        self.files[self.frontend + "/manifest.json"] = (b"fixture manifest", 0o644)
        self.files[self.frontend + "/smoke.py"] = (b"fixture smoke", 0o644)
        self.cert = "etc/letsencrypt/archive/zolotoy.dev/privkey1.pem"
        self.files[self.cert] = (b"not a real key", 0o600)
        self.files["etc/ssh/ssh_host_ed25519_key"] = (b"not a real host key", 0o600)

    def build(self):
        a = self.source / "recovery.tar.gz"
        with tarfile.open(a, "w:gz") as tar:
            for name, (body, mode) in self.files.items():
                member = tarfile.TarInfo(name)
                member.size, member.mode = len(body), mode
                tar.addfile(member, io.BytesIO(body))
            for name, target in self.links.items():
                member = tarfile.TarInfo(name)
                member.type, member.linkname = tarfile.SYMTYPE, target
                tar.addfile(member)
        (self.source / "manifest.json").write_text(json.dumps({
            "schema": 1, "sha256": hashlib.sha256(a.read_bytes()).hexdigest(),
            "bytes": a.stat().st_size}))
        for name in ("packages.tsv", "systemd-unit-states.txt"):
            (self.source / name).write_text("fixture\n")
        for p in self.source.iterdir():
            p.chmod(0o600)

    def test_exact_sidecars_and_opt_in_cert(self):
        self.build()
        self.assertEqual(extras.stage(self.source, self.target, [self.cert]), 3)
        report = json.loads((self.target / "review.json").read_text())
        self.assertFalse(report["safe_to_install"])
        self.assertEqual(report["symlinks_created"], 0)
        self.assertEqual({row["path"] for row in report["files"]},
                         {self.frontend + "/manifest.json", self.frontend + "/smoke.py", self.cert})
        for row in report["files"]:
            p = self.target / "files" / row["path"]
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), row["sha256"])
        self.assertFalse(any(p.is_symlink() for p in self.target.rglob("*")))

    def test_sidecars_only_by_default(self):
        self.build()
        self.assertEqual(extras.stage(self.source, self.target, []), 2)
        self.assertFalse((self.target / "files" / self.cert).exists())

    def test_forbidden_paths(self):
        self.build()
        for bad in ("etc/ssh/ssh_host_ed25519_key", "etc/letsencrypt/archive/origin.zolotoy.dev/privkey1.pem",
                    "etc/caddy/../ssh/key", "var/www/zolotoy-dev/releases/current",
                    "/etc/caddy/Caddyfile", "etc/caddy/*"):
            with self.subTest(path=bad), self.assertRaises(recovery.RecoveryError):
                extras.stage(self.source, self.target, [bad])
            self.assertFalse(self.target.exists())

    def test_missing_sidecar_refused(self):
        del self.files[self.frontend + "/smoke.py"]
        self.build()
        with self.assertRaises(recovery.RecoveryError):
            extras.stage(self.source, self.target, [])
        self.assertFalse(self.target.exists())

    def test_symlink_sidecar_refused(self):
        del self.files[self.frontend + "/smoke.py"]
        self.links[self.frontend + "/smoke.py"] = "/outside"
        self.build()
        with self.assertRaises(recovery.RecoveryError):
            extras.stage(self.source, self.target, [])

    def test_unsafe_mode_refused(self):
        self.files[self.cert] = (b"fixture", 0o666)
        self.build()
        with self.assertRaises(recovery.RecoveryError):
            extras.stage(self.source, self.target, [self.cert])

    def test_hash_mismatch_refused(self):
        self.build()
        with (self.source / "recovery.tar.gz").open("ab") as out:
            out.write(b"unexpected")
        with self.assertRaises(recovery.RecoveryError):
            extras.stage(self.source, self.target, [])

    def test_existing_stage_untouched(self):
        self.build()
        self.target.mkdir()
        (self.target / "marker").write_text("keep")
        with self.assertRaises(recovery.RecoveryError):
            extras.stage(self.source, self.target, [])
        self.assertEqual((self.target / "marker").read_text(), "keep")


if __name__ == "__main__":
    unittest.main()
