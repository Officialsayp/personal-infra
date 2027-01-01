#!/usr/bin/env python3
"""Stage explicit regular recovery files needed beyond the F2 public payload.

Offline only. No link creation, service activation, credential retrieval or
installation. Review paths, bytes, original identities and modes privately.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tarfile

import recover_web_releases as web
import recovery_archive as recovery
import rehearse_independent_recovery as drill
from review_certbot_systemd import PRODUCTION_CERT_NAMES, HOOK

UNITS = ("maxzolotoy-offsite-backup", "maxzolotoy-restic-check",
         "site-releases-prune")
WRAPPERS = {"usr/local/sbin/maxzolotoy-offsite-backup",
            "usr/local/sbin/maxzolotoy-restic-check",
            "usr/local/sbin/site-recovery.py"}
LIMIT = 4096


def permitted(path, release):
    if path in {f"var/www/zolotoy-dev-production/releases/{release}/{name}"
                for name in ("manifest.json", "smoke.py")}:
        return True
    if path == HOOK or path in WRAPPERS or path in {
            "usr/local/sbin/site-releases-prune", "usr/local/sbin/site-releases-prune.py",
            "etc/letsencrypt/cli.ini", "etc/letsencrypt/options-ssl-nginx.conf",
            "etc/letsencrypt/ssl-dhparams.pem"}:
        return True
    for name in PRODUCTION_CERT_NAMES:
        if path == f"etc/letsencrypt/renewal/{name}.conf":
            return True
        if re.fullmatch(rf"etc/letsencrypt/archive/{re.escape(name)}/"
                        r"(cert|chain|fullchain|privkey)[1-9][0-9]*\.pem", path):
            return True
    if path.startswith("etc/letsencrypt/accounts/"):
        return True  # ACME account state, sensitive; only independently reviewed paths
    if path.startswith(("etc/caddy/", "var/lib/caddy/")):
        return True  # retained inactive recovery dependency, not a live edge
    for unit in UNITS:
        for kind in ("service", "timer"):
            prefix = f"etc/systemd/system/{unit}.{kind}"
            if path == prefix or (path.startswith(prefix + ".d/") and path.endswith(".conf")):
                return True
    return False


def stage(source: Path, destination: Path, extra_paths: list[str]):
    manifest, records, _ = drill.verify_four(source)
    release = web.select(records)["zolotoy"][0]
    required = {f"var/www/zolotoy-dev-production/releases/{release}/{name}"
                for name in ("manifest.json", "smoke.py")}
    if not isinstance(extra_paths, list) or len(extra_paths) > LIMIT:
        raise recovery.RecoveryError("Expected bounded explicit path list")
    requested = set()
    for path in extra_paths:
        if (not isinstance(path, str) or not path or path != recovery.normalize_path(path)
                or path in requested or not permitted(path, release)):
            raise recovery.RecoveryError("Unexpected or duplicate supplemental path")
        requested.add(path)
    requested |= required
    members = dict((name, member) for member, name in records)
    for path in requested:
        item = members.get(path)
        if item is None or not item.isfile():
            raise recovery.RecoveryError("Missing or nonregular supplemental file")
        if item.mode & 0o7022:
            raise recovery.RecoveryError("Unsafe archived mode")
        if (path not in required and not path.startswith(("etc/caddy/", "var/lib/caddy/"))
                and (item.uid != 0 or item.gid != 0)):
            raise recovery.RecoveryError("Unexpected non-root supplemental identity")
    target = recovery.validate_stage_target(destination)
    parent = target.parent
    info = parent.lstat()
    if (parent.resolve() != parent or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700
            or source == target or source in target.parents or target in source.parents):
        raise recovery.RecoveryError("Use a separate canonical private staging parent")
    created = False
    old_umask = os.umask(0o077)
    try:
        target.mkdir(mode=0o700)
        created = True
        fd = os.open(source / "recovery.tar.gz", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        rows = []
        with os.fdopen(fd, "rb") as handle:
            before = web.verify_open_file(handle, manifest)
            with tarfile.open(fileobj=handle, mode="r:gz") as archive:
                for name in sorted(requested):
                    member = members[name]
                    out = target / "files" / name
                    out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    digest = hashlib.sha256()
                    with archive.extractfile(member) as original, out.open("xb") as saved:
                        while block := original.read(recovery.CHUNK):
                            saved.write(block)
                            digest.update(block)
                    out.chmod(0o600)
                    if out.stat().st_size != member.size:
                        raise recovery.RecoveryError("Supplemental file length mismatch")
                    rows.append({"path": name, "sha256": digest.hexdigest(),
                                 "bytes": member.size, "uid": member.uid, "gid": member.gid,
                                 "mode": f"{member.mode & 0o7777:04o}"})
            if before != web.verify_open_file(handle, manifest):
                raise recovery.RecoveryError("Archive changed during staging")
        # No raw paths, hashes or credentials are emitted to stdout.
        report = {"schema": 1, "archive_sha256": manifest["sha256"],
                  "frontend_release_id": release, "files": rows,
                  "symlinks_created": 0, "safe_to_install": False}
        with (target / "review.json").open("x", encoding="utf-8") as out:
            json.dump(report, out, indent=2)
        return len(rows)
    except BaseException:
        if created:
            shutil.rmtree(target)
        raise
    finally:
        os.umask(old_umask)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recovery_set", type=Path)
    parser.add_argument("--stage-dir", type=Path, required=True)
    parser.add_argument("--paths-file", type=Path,
                        help="Private JSON list of explicitly reviewed additional archive paths")
    parser.add_argument("--acknowledge-sensitive-data", action="store_true", required=True)
    args = parser.parse_args()
    try:
        paths = []
        if args.paths_file is not None:
            info = args.paths_file.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_size > 1024 * 1024):
                raise recovery.RecoveryError("Unsafe supplemental path list")
            paths = json.loads(args.paths_file.read_text())
        count = stage(args.recovery_set.resolve(strict=True), args.stage_dir, paths)
        print(f"Supplemental regular files staged: {count}; safe_to_install=false")
        return 0
    except (OSError, ValueError, TypeError, recovery.RecoveryError, tarfile.TarError, EOFError):
        print("Supplemental staging refused/failed; private details withheld", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
