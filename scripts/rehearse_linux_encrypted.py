#!/usr/bin/env python3
"""Read-only H2 on an operator-created, private, file-backed LUKS2 mount.

No formatting, mounting, key creation, live config or public export. Run in a
private mount namespace from an independently verified root terminal.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import getpass
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import warnings

import check_web_vps_drift as drift
import recovery_archive as recovery
import rehearse_independent_recovery as drill
import stage_hostkey_extras as extras

GIB = 1024 ** 3
MIN_IMAGE = 6 * GIB
MIN_FREE = 3 * GIB
ROOT_RESERVE = 10 * GIB
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
NAME = re.compile(r"hostkey-recovery-[a-zA-Z0-9]{8}")
PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
ENV = {"PATH": PATH, "LC_ALL": "C"}
ERROR = recovery.RecoveryError


def require(condition, message):
    if not condition:
        raise ERROR(message)


def command(*args):
    """Fixed local metadata probes; do not emit command output."""
    tool = shutil.which(args[0], path=PATH)
    require(tool is not None, "Required local tool unavailable")
    return subprocess.run([tool, *args[1:]], env=ENV, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          check=True, text=True, timeout=15).stdout.strip()


def devnum(value):
    return f"{os.major(value)}:{os.minor(value)}"


def private(path, directory):
    info = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path
            and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            and info.st_uid == info.st_gid == 0
            and stat.S_IMODE(info.st_mode) == (0o700 if directory else 0o600)
            and (directory or info.st_nlink == 1), "Unsafe private path")
    return info


def mount_record(text, mount, device):
    rows = []
    for line in text.splitlines():
        left, right = line.split(" - ", 1)
        fields, tail = left.split(), right.split()
        # Mount paths are kernel-octal-escaped. The dedicated path cannot
        # contain escapes; decode others so a nested mount is not missed.
        target = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), fields[4])
        rows.append((target, fields, tail))
    matches = [(f, t) for p, f, t in rows if p == str(mount)]
    require(len(matches) == 1, "Missing or ambiguous exact mount")
    fields, tail = matches[0]
    require(fields[2] == device and fields[3] == "/" and tail[0] == "ext4"
            and {"rw", "nodev", "nosuid", "noexec"} <= set(fields[5].split(","))
            and not any(x.startswith(("shared:", "master:", "propagate_from:"))
                        for x in fields[6:]), "Unexpected mount identity, options or propagation")
    require(not any(p.startswith(str(mount) + "/")
                    or (p != str(mount) and f[2] == device) for p, f, _ in rows),
            "Nested mount or another mount of the staging filesystem")
    return fields[0]


def verify_mount(parent, luks_uuid, fs_uuid, *, capacity=False):
    """Bind the exact root-owned image inode -> loop -> LUKS2 -> ext4 mount."""
    require(sys.platform == "linux" and os.geteuid() == 0, "Linux root required")
    require(parent.parent == Path("/var/tmp").resolve()
            and NAME.fullmatch(parent.name), "Use a dedicated canonical staging parent")
    require(UUID.fullmatch(luks_uuid) and UUID.fullmatch(fs_uuid),
            "Two exact UUIDs required")
    private(parent, True)
    image, mount = parent / "stage.img", parent / "mount"
    image_info = private(image, False)
    mounted = private(mount, True)
    require(image_info.st_size >= MIN_IMAGE
            and image_info.st_blocks * 512 >= image_info.st_size,
            "Image must be fully allocated")
    require(mounted.st_dev != image_info.st_dev, "Staging is on backing filesystem")
    mapper = Path("/dev/mapper") / parent.name
    mapped = mapper.stat()
    require(stat.S_ISBLK(mapped.st_mode) and mapped.st_rdev == mounted.st_dev,
            "Wrong mapper device")
    mount_id = mount_record(Path("/proc/self/mountinfo").read_text(),
                            mount, devnum(mounted.st_dev))
    status = command("cryptsetup", "status", str(mapper))
    fields = dict(re.findall(r"^\s+(type|device):\s+(\S+)\s*$", status, re.M))
    loop = fields.get("device", "")
    require(fields.get("type") == "LUKS2" and re.fullmatch(r"/dev/loop[0-9]+", loop),
            "Not a LUKS2 loop mapping")
    loop_info = Path(loop).stat()
    require(stat.S_ISBLK(loop_info.st_mode), "Not a loop block device")
    # Check actual kernel dm slave, not just status text.
    dm = Path("/sys/dev/block") / devnum(mapped.st_rdev)
    require((dm / "dm/uuid").read_text().strip()
            == "CRYPT-LUKS2-" + luks_uuid.replace("-", "") + "-" + parent.name,
            "Kernel dm UUID mismatch")
    slaves = list((dm / "slaves").iterdir())
    require(len(slaves) == 1 and slaves[0].name == Path(loop).name
            and (slaves[0] / "dev").read_text().strip() == devnum(loop_info.st_rdev),
            "Mapper slave mismatch")
    listing = json.loads(command("losetup", "--list", "--json", "--output",
                                 "NAME,BACK-FILE,BACK-INO,BACK-MAJ:MIN,OFFSET,SIZELIMIT", loop))
    rows = listing.get("loopdevices", [])
    require(len(rows) == 1, "Ambiguous loop identity")
    row = rows[0]
    require(row.get("name") == loop and row.get("back-file") == str(image)
            and str(row.get("back-ino")) == str(image_info.st_ino)
            and row.get("back-maj:min") == devnum(image_info.st_dev)
            and str(row.get("offset")) == "0" and str(row.get("sizelimit")) == "0",
            "Wrong backing file identity")
    require(command("cryptsetup", "luksUUID", loop) == luks_uuid
            and command("blkid", "-p", "-s", "UUID", "-o", "value", str(mapper)) == fs_uuid,
            "UUID drift")
    require(len(Path("/proc/swaps").read_text().splitlines()) == 1,
            "Active swap is not allowed")
    require(not Path("/proc/sys/kernel/core_pattern").read_text().lstrip().startswith("|"),
            "Piped crash collection is not allowed")
    if capacity:
        require(shutil.disk_usage(mount).free >= MIN_FREE
                and shutil.disk_usage(parent).free >= ROOT_RESERVE, "Insufficient free space")
    return (mount_id, mounted.st_dev, mounted.st_ino,
            image_info.st_dev, image_info.st_ino, loop_info.st_rdev)


def expiry(value):
    end = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    require(now < end <= now + timedelta(hours=24), "Expiry must be within 24 hours")
    return end


def hidden(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        value = getpass.getpass(prompt)
    require(bool(value), "Missing independent input")
    return value


def validate_sidecars(work, release):
    """Check exact staged frontend manifest coverage without running smoke.py."""
    base = work / "sidecars/files/var/www/zolotoy-dev-production/releases" / release
    site = work / "selected/web-payload/zolotoy"
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "Duplicate manifest key")
            result[key] = value
        return result

    manifest = json.loads((base / "manifest.json").read_text(), object_pairs_hook=unique_pairs)
    require(isinstance(manifest, dict) and manifest.get("version") == 1 and manifest.get("release_id") == release
            and manifest.get("smoke_sha256") == recovery.digest_file(base / "smoke.py"),
            "Frontend sidecar identity/checksum mismatch")
    files = manifest.get("files")
    actual = {}
    for p in site.rglob("*"):
        info = p.lstat()
        require(not p.is_symlink() and (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)),
                "Unsafe staged public payload")
        if stat.S_ISREG(info.st_mode):
            actual[p.relative_to(site).as_posix()] = recovery.digest_file(p)
    require(isinstance(files, dict) and files == actual
            and (site / "release-id.txt").read_bytes() == (release + "\n").encode(),
            "Frontend exact file inventory or release ID mismatch")
    return len(actual)


def validate_report(report, saypix_release, frontend_release):
    require(report.get("release_ids") == {"saypix": saypix_release, "zolotoy": frontend_release},
            "Current release drift")
    require(report.get("four_recovery_files") is True
            and report.get("archive_sha256_size_gzip") == "pass"
            and report.get("reviewed_config_files_matched") == 11
            and report.get("nginx_plan_validated") is True
            and report.get("symlinks_created") == 0
            and report.get("safe_to_install") is False,
            "Incomplete recovery review")


def stage(work, guard, end, saypix_release, frontend_release):
    """Create only this new work tree; fail closed and remove it on failure."""
    guard()
    work.mkdir(mode=0o700)
    try:
        private(work, True)
        snapshot = hidden("Exact full snapshot ID (hidden): ")
        set_name = hidden("Exact Recovery Set name (hidden): ")
        drill.validate_identity(snapshot, set_name)
        baseline = json.loads(drill.BASELINE.read_text())
        drift.validate(baseline)
        require(datetime.now(timezone.utc) < end, "Retention deadline expired")
        guard()
        temp = work / "tmp"
        temp.mkdir(mode=0o700)
        env = dict(ENV, HOME=str(temp), TMPDIR=str(temp), TMP=str(temp), TEMP=str(temp),
                   XDG_CACHE_HOME=str(temp), XDG_CONFIG_HOME=str(temp),
                   XDG_DATA_HOME=str(temp), XDG_STATE_HOME=str(temp), AWS_DEFAULT_REGION="ru-1")
        try:
            for key in ("RESTIC_REPOSITORY", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "RESTIC_PASSWORD"):
                env[key] = hidden(key + " (hidden): ")
            require(env["RESTIC_REPOSITORY"].startswith("s3:https://"), "HTTPS S3 required")
            restic = shutil.which("restic", path=PATH)
            require(restic is not None, "Restic unavailable")
            guard()
            require(datetime.now(timezone.utc) < end, "Retention deadline expired")
            drill.retrieve_four(restic, env, snapshot, set_name, work / "set")
        finally:
            env.clear()
        guard()
        report = drill.prepare_stage(work / "set", work / "selected", baseline)
        validate_report(report, saypix_release, frontend_release)
        guard()
        require(datetime.now(timezone.utc) < end, "Retention deadline expired")
        count = extras.stage(work / "set", work / "sidecars", [])
        require(count == 2, "Unexpected sidecar count")
        files = validate_sidecars(work, frontend_release)
        guard()
        require(datetime.now(timezone.utc) < end, "Retention deadline expired")
        shutil.rmtree(temp)
        manifest = recovery.read_manifest(work / "set")
        with (work / "linux-review.json").open("x") as output:
            json.dump({"safe_to_install": False, "archive_sha_size_gzip": "pass",
                       "snapshot_id": snapshot, "recovery_set": set_name,
                       "archive_sha256": manifest["sha256"], "archive_bytes": manifest["bytes"],
                       "current_ids_matched": True, "frontend_files_verified": files,
                       "sidecars_verified": count, "expires_utc": end.isoformat(),
                       "operator_cleanup_required": True}, output)
        guard()
        print("H2 staging verified; encrypted work retained; safe_to_install=false; close mount before leaving.")
    except BaseException:
        try:
            guard()
            private(work, True)
            shutil.rmtree(work)
        except BaseException:
            print("Cleanup blocked; isolate and recover the verified encrypted mount manually.",
                  file=sys.stderr)
        raise


def interrupt(_signum, _frame):
    raise InterruptedError("Interrupted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, required=True)
    parser.add_argument("--luks-uuid", required=True)
    parser.add_argument("--fs-uuid", required=True)
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--check-only", action="store_true")
    parser.add_argument("--expires-utc")
    parser.add_argument("--saypix-release")
    parser.add_argument("--frontend-release")
    parser.add_argument("--acknowledge-sensitive-data", action="store_true")
    parser.add_argument("--confirm-read-only-s3", action="store_true")
    args = parser.parse_args()
    old_umask = os.umask(0o077)
    cwd = Path.cwd()
    try:
        require(os.uname().nodename == args.hostname, "Host identity mismatch")
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        identity = verify_mount(args.parent, args.luks_uuid, args.fs_uuid,
                                capacity=not args.check_only)
        # Pin the filesystem against ordinary unmount; private namespace avoids
        # propagation of others' mounts/unmounts. No parallel privileged changes.
        os.chdir(args.parent / "mount")

        def guard():
            require(verify_mount(args.parent, args.luks_uuid, args.fs_uuid) == identity,
                    "Mount identity changed")

        guard()
        if args.check_only:
            print("Encrypted mount identity verified; no retrieval or installation.")
            return 0
        require(args.acknowledge_sensitive_data and args.confirm_read_only_s3 and sys.stdin.isatty()
                and args.expires_utc and re.fullmatch(drill.web.SITES["saypix"][1], args.saypix_release or "")
                and re.fullmatch(drill.web.SITES["zolotoy"][1], args.frontend_release or ""),
                "Interactive owner consent and exact current releases required")
        end = expiry(args.expires_utc)
        for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, interrupt)
        stage(args.parent / "mount/work", guard, end, args.saypix_release, args.frontend_release)
        return 0
    except Exception:
        print("Linux H2 refused/failed; private details withheld; cleanup/closure required.", file=sys.stderr)
        return 1
    finally:
        os.chdir(cwd)
        os.umask(old_umask)


if __name__ == "__main__":
    raise SystemExit(main())
