"""Synthetic gate/sidecar/cleanup tests; no device creation or Restic restore."""
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import rehearse_linux_encrypted as linux


class MountGateTests(unittest.TestCase):
    def setUp(self):
        self.parent = Path("/var/tmp").resolve() / "hostkey-recovery-12345678"
        self.mount = self.parent / "mount"
        self.img = self.parent / "stage.img"
        self.mapper = Path("/dev/mapper") / self.parent.name
        self.loop = Path("/dev/loop7")
        self.luks = "12345678-1234-1234-1234-123456789abc"
        self.fs = "87654321-4321-4321-4321-cba987654321"
        self.backing_dev = os.makedev(8, 1)
        self.mapped_dev = os.makedev(253, 4)
        self.loop_dev = os.makedev(7, 7)
        self.dm = Path("/sys/dev/block/253:4")
        self.slave = self.dm / "slaves/loop7"
        self.line = f"31 20 253:4 / {self.mount} rw,nosuid,nodev,noexec - ext4 {self.mapper} rw"
        self.info = {
            self.img: SimpleNamespace(st_dev=self.backing_dev, st_ino=91, st_size=6 * linux.GIB,
                                      st_blocks=6 * linux.GIB // 512),
            self.mount: SimpleNamespace(st_dev=self.mapped_dev, st_ino=2),
        }
        self.stats = {
            self.mapper: SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=self.mapped_dev),
            self.loop: SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=self.loop_dev),
        }
        self.reads = {
            Path("/proc/self/mountinfo"): self.line,
            Path("/proc/swaps"): "Filename Type Size Used Priority\n",
            Path("/proc/sys/kernel/core_pattern"): "core\n",
            self.dm / "dm/uuid": "CRYPT-LUKS2-" + self.luks.replace("-", "") + "-" + self.parent.name,
            self.slave / "dev": "7:7",
        }
        self.row = {"name": str(self.loop), "back-file": str(self.img), "back-ino": 91,
                    "back-maj:min": "8:1", "offset": 0, "sizelimit": 0}
        self.status = "active\n  type: LUKS2\n  device: /dev/loop7"
        self.free = 20 * linux.GIB

    def probe(self, *args):
        if args[:2] == ("cryptsetup", "status"):
            return self.status
        if args[0] == "losetup":
            return json.dumps({"loopdevices": [self.row]})
        if args[:2] == ("cryptsetup", "luksUUID"):
            return self.luks
        if args[0] == "blkid":
            return self.fs
        self.fail("Unexpected metadata probe")

    def verify(self, **kw):
        # Patch only metadata, never run a real device command.
        with patch.object(linux.os, "geteuid", return_value=0), \
                patch.object(linux, "private", side_effect=lambda p, _: self.info.get(p)), \
                patch.object(linux.Path, "stat", autospec=True,
                             side_effect=lambda p, **_: self.stats[p]), \
                patch.object(linux.Path, "read_text", autospec=True,
                             side_effect=lambda p, **_: self.reads[p]), \
                patch.object(linux.Path, "iterdir", autospec=True, return_value=[self.slave]), \
                patch.object(linux, "command", side_effect=self.probe), \
                patch.object(linux.shutil, "disk_usage", return_value=SimpleNamespace(free=self.free)), \
                patch.object(linux.Path, "resolve", autospec=True,
                             side_effect=lambda p, **_: self.parent.parent if p == Path("/var/tmp") else p):
            return linux.verify_mount(self.parent, self.luks, kw.get("fs", self.fs), capacity=True)

    def test_exact_identity_metadata(self):
        self.assertEqual(self.verify()[0], "31")

    def test_plain_backing_filesystem_refused(self):
        self.info[self.mount].st_dev = self.backing_dev
        with self.assertRaises(linux.ERROR):
            self.verify()

    def test_missing_mount_refused(self):
        self.reads[Path("/proc/self/mountinfo")] = "20 1 8:1 / / rw - ext4 /dev/sda1 rw"
        with self.assertRaises(linux.ERROR):
            self.verify()

    def test_nested_or_shared_mount_refused(self):
        for line in (self.line + f"\n32 31 8:1 / {self.mount}/work rw - ext4 /dev/sda1 rw",
                     self.line.replace(" - ext4", " shared:3 - ext4"),
                     self.line.replace("noexec", "exec")):
            with self.subTest(line=line):
                self.reads[Path("/proc/self/mountinfo")] = line
                with self.assertRaises(linux.ERROR):
                    self.verify()

    def test_wrong_encryption_and_backing_inode_refused(self):
        self.status = self.status.replace("LUKS2", "PLAIN")
        with self.assertRaises(linux.ERROR):
            self.verify()
        self.status = self.status.replace("PLAIN", "LUKS2")
        self.row["back-ino"] = 92
        with self.assertRaises(linux.ERROR):
            self.verify()

    def test_uuid_drift_refused(self):
        with self.assertRaises(linux.ERROR):
            self.verify(fs="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")

    def test_piped_crash_collection_refused(self):
        self.reads[Path("/proc/sys/kernel/core_pattern")] = "|/collector"
        with self.assertRaises(linux.ERROR):
            self.verify()

    def test_swap_capacity_and_sparse_image_refused(self):
        self.reads[Path("/proc/swaps")] += "/swapfile file 1024 0 -2\n"
        with self.assertRaises(linux.ERROR):
            self.verify()
        self.reads[Path("/proc/swaps")] = "Filename Type Size Used Priority\n"
        self.free = linux.GIB
        with self.assertRaises(linux.ERROR):
            self.verify()
        self.free = 20 * linux.GIB
        self.info[self.img].st_blocks = 0
        with self.assertRaises(linux.ERROR):
            self.verify()


class OfflineBoundaryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve() / "work"
        self.release = "b" * 40 + "-123456-1"
        self.end = datetime.now(timezone.utc) + timedelta(hours=1)

    def test_no_retrieval_on_mount_refusal(self):
        with patch.object(linux.drill, "retrieve_four") as retrieve, \
                patch.object(linux, "hidden") as prompt:
            with self.assertRaises(linux.ERROR):
                linux.stage(self.work, Mock(side_effect=linux.ERROR("mount")), self.end,
                            "a" * 40, self.release)
            retrieve.assert_not_called()
            prompt.assert_not_called()
            self.assertFalse(self.work.exists())

    def test_existing_work_not_removed(self):
        self.work.mkdir(mode=0o700)
        marker = self.work / "marker"
        marker.write_text("untouched")
        with patch.object(linux.drill, "retrieve_four") as retrieve:
            with self.assertRaises(FileExistsError):
                linux.stage(self.work, Mock(), self.end, "a" * 40, self.release)
            retrieve.assert_not_called()
        self.assertEqual(marker.read_text(), "untouched")

    def test_failure_during_input_removes_only_new_work(self):
        marker = self.work.parent / "marker"
        marker.write_text("keep")
        with patch.object(linux, "private"), patch.object(linux, "hidden", side_effect=linux.ERROR("input")), \
                patch.object(linux.drill, "retrieve_four") as retrieve:
            with self.assertRaises(linux.ERROR):
                linux.stage(self.work, Mock(), self.end, "a" * 40, self.release)
            retrieve.assert_not_called()
        self.assertFalse(self.work.exists())
        self.assertEqual(marker.read_text(), "keep")

    def test_mount_drift_prevents_cleanup_on_unverified_path(self):
        with patch.object(linux, "private"), patch.object(linux, "hidden", side_effect=linux.ERROR("input")), \
                patch.object(linux.drill, "retrieve_four") as retrieve, \
                patch.object(linux.shutil, "rmtree") as remove, patch("sys.stderr", new=io.StringIO()):
            with self.assertRaises(linux.ERROR):
                linux.stage(self.work, Mock(side_effect=[None, linux.ERROR("drift")]),
                            self.end, "a" * 40, self.release)
            retrieve.assert_not_called()
            remove.assert_not_called()

    def test_exact_current_and_review_report_required(self):
        report = {"release_ids": {"saypix": "a" * 40, "zolotoy": self.release},
                  "four_recovery_files": True, "archive_sha256_size_gzip": "pass",
                  "reviewed_config_files_matched": 11, "nginx_plan_validated": True,
                  "symlinks_created": 0, "safe_to_install": False}
        linux.validate_report(report, "a" * 40, self.release)
        with self.assertRaises(linux.ERROR):
            linux.validate_report(report, "c" * 40, self.release)
        for key, value in (("four_recovery_files", False),
                           ("archive_sha256_size_gzip", "fail"),
                           ("reviewed_config_files_matched", 10),
                           ("nginx_plan_validated", False),
                           ("symlinks_created", 1), ("safe_to_install", True)):
            with self.subTest(key=key), self.assertRaises(linux.ERROR):
                linux.validate_report(dict(report, **{key: value}), "a" * 40, self.release)

    def test_expired_or_overlong_retention_refused(self):
        for offset in (-1, 25):
            time = datetime.now(timezone.utc) + timedelta(hours=offset)
            with self.assertRaises(linux.ERROR):
                linux.expiry(time.strftime("%Y-%m-%dT%H:%M:%SZ"))

    def test_exact_manifest_and_smoke_checks_offline(self):
        root = self.work / "sidecars/files/var/www/zolotoy-dev-production/releases" / self.release
        site = self.work / "selected/web-payload/zolotoy"
        root.mkdir(parents=True)
        site.mkdir(parents=True)
        (site / "release-id.txt").write_text(self.release + "\n")
        (site / "index.html").write_text("synthetic")
        (root / "smoke.py").write_text("# not executed")
        digest = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
        manifest = {"version": 1, "release_id": self.release, "smoke_sha256": digest(root / "smoke.py"),
                    "files": {p.name: digest(p) for p in site.iterdir()}}
        (root / "manifest.json").write_text(json.dumps(manifest))
        self.assertEqual(linux.validate_sidecars(self.work, self.release), 2)
        (site / "index.html").write_text("drift")
        with self.assertRaises(linux.ERROR):
            linux.validate_sidecars(self.work, self.release)
        (site / "index.html").write_text("synthetic")
        (root / "smoke.py").write_text("# drift")
        with self.assertRaises(linux.ERROR):
            linux.validate_sidecars(self.work, self.release)
        (root / "smoke.py").write_text("# not executed")
        (site / "extra").write_text("extra")
        with self.assertRaises(linux.ERROR):
            linux.validate_sidecars(self.work, self.release)


if __name__ == "__main__":
    unittest.main()
