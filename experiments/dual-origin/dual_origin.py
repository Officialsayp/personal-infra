#!/usr/bin/env python3
"""Two-origin static release protocol. Install reviewed, root-owned code first."""
from contextlib import redirect_stdout
import argparse
import hashlib
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

SITES = {
    "max": ("maxzolotoy-com", "deploy", "/var/www/maxzolotoy", "maxzolotoy.com"),
    "front": ("zolotoy-dev-frontend", "zolotoyprod", "/var/www/zolotoy-dev-production", "zolotoy.dev"),
}
IPS = {"ru": "135.106.186.27", "uk": "150.241.239.173"}
MAX_RAW = 16 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_FILES = 512
HEX = re.compile(r"[a-f0-9]{64}")
COMMIT = re.compile(r"[a-f0-9]{40}")
NUM = re.compile(r"[1-9][0-9]{0,19}")
TERMINAL = {"COMMITTED", "ROLLED_BACK"}
VERIFIER_HASH = {"max": "2c85b1c3100cddb6a5a5fbd0aad4655f6b9890fe138c2a1e76b292becc9b0b01",
                 "front": "be051404920c33441cc19c2c6d26bcf92998c3950d250cc3f69fa0697d914f1c"}
FIELDS = {"tx", "candidate", "previous", "baseline_hash", "archive_sha", "commit", "run", "attempt"}
OPS = {"prepare", "activate", "verify", "commit", "rollback"}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def release_ok(site, value):
    if not isinstance(value, str):
        return False
    if site == "max":
        return bool(COMMIT.fullmatch(value))
    return bool(re.fullmatch(r"[a-f0-9]{40}-[1-9][0-9]{0,19}-[1-9][0-9]{0,5}|prod-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{12}", value))


def validate(site, data):
    require(set(data) == FIELDS and all(isinstance(v, str) for v in data.values()), "Invalid transaction fields")
    for field in ("tx", "baseline_hash", "archive_sha"):
        require(HEX.fullmatch(data[field]), "Invalid digest")
    require(COMMIT.fullmatch(data["commit"]) and NUM.fullmatch(data["run"]) and
            re.fullmatch(r"[1-9][0-9]{0,5}", data["attempt"]), "Invalid provenance")
    expected = data["commit"] if site == "max" else "-".join((data["commit"], data["run"], data["attempt"]))
    require(data["candidate"] == expected and release_ok(site, data["previous"]), "Invalid release identity")
    require(data["tx"] == sha(canonical({k: v for k, v in data.items() if k != "tx"})), "Transaction digest mismatch")
    return data


def make_tx(site, commit, run, attempt, archive_sha, baseline):
    obj = {"candidate": commit if site == "max" else f"{commit}-{run}-{attempt}", "previous": baseline["current"],
           "baseline_hash": baseline["current_hash"], "archive_sha": archive_sha, "commit": commit,
           "run": run, "attempt": attempt}
    obj["tx"] = sha(canonical(obj))
    return validate(site, obj)


def hash_inventory(files):
    return sha(canonical({n: sha(v) for n, v in files.items()}))


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sync_tree(root):
    for directory, dirs, files in os.walk(root, topdown=False, followlinks=False):
        for name in files:
            path = Path(directory) / name
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                require(stat.S_ISREG(os.fstat(fd).st_mode), "Unsafe fsync file")
                os.fsync(fd)
            finally:
                os.close(fd)
        fsync_dir(directory)


class DiskState:
    def __init__(self, base):
        self.base = base
        self.path = base / ".dual-origin-state"
        self.path.mkdir(mode=0o700, exist_ok=True)
        s = self.path.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700,
                "Invalid state location")
        fsync_dir(base)

    def read(self):
        path = self.path / "state.json"
        if not os.path.lexists(path):
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            s = os.fstat(f.fileno())
            require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and s.st_size < 4096,
                    "Invalid state file")
            return json.load(f)

    def write(self, journal):
        fd, name = tempfile.mkstemp(prefix=".journal-", dir=self.path)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(canonical(journal))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.path / "state.json")
            fsync_dir(self.path)
        finally:
            if os.path.lexists(name):
                os.unlink(name)


class Engine:
    """All state transitions occur under the site's existing deployment/prune lock."""
    def __init__(self, site, backend, store):
        self.site = site
        self.backend = backend
        self.store = store

    def journal(self):
        j = self.store.read()
        if j is not None:
            require(set(j) == {"transaction", "phase", "candidate_hash"} and
                    j["phase"] in {"PREPARING", "STAGED", "SWITCHING", "ACTIVE",
                                   "COMMITTED", "ROLLBACK_INTENT", "ROLLED_BACK"}, "Invalid journal")
            validate(self.site, j["transaction"])
            require(j["candidate_hash"] is None or HEX.fullmatch(j["candidate_hash"]), "Invalid candidate hash")
        return j

    def save(self, data, phase, candidate_hash=None):
        j = {"transaction": data, "phase": phase, "candidate_hash": candidate_hash}
        self.store.write(j)
        return j

    def status(self, j=None):
        current, current_hash = self.backend.current()
        return {"current": current, "current_hash": current_hash,
                "journal": self.journal() if j is None else j}

    def baseline(self, data):
        require(self.backend.current() == (data["previous"], data["baseline_hash"]), "Baseline changed")

    def candidate(self, data, j):
        require(j["candidate_hash"] and self.backend.inventory(data["candidate"]) == j["candidate_hash"],
                "Staged candidate changed")

    def run(self, op, data=None, raw=None):
        with self.backend.lock():
            j = self.journal()
            if op == "status":
                return self.status(j)
            require(op in OPS, "Unknown operation")
            data = validate(self.site, data)
            matching = j is not None and j["transaction"] == data
            if op == "prepare":
                require(raw is not None and len(raw) <= MAX_RAW and sha(raw) == data["archive_sha"], "Invalid archive")
                if matching and j["phase"] == "STAGED":
                    self.baseline(data)
                    self.candidate(data, j)
                    self.backend.check_assets(data["previous"], data["candidate"])
                    self.backend.protect(data["previous"], data["candidate"])
                    return self.status(j)
                require(not j or j["phase"] in TERMINAL or (matching and j["phase"] == "PREPARING"),
                        "Unresolved deployment; recover before preparing")
                require(not matching or j["phase"] == "PREPARING", "Transaction already terminal")
                self.baseline(data)
                self.backend.smoke(data["previous"], legacy=True)
                j = self.save(data, "PREPARING")
                candidate_hash = self.backend.stage(data, raw)
                self.backend.check_assets(data["previous"], data["candidate"])
                self.baseline(data)
                self.backend.protect(data["previous"], data["candidate"])
                j = self.save(data, "STAGED", candidate_hash)
            elif op == "rollback":
                if not matching:
                    require(not j or j["phase"] in TERMINAL, "Different transaction owns this origin")
                    self.baseline(data)
                    self.backend.smoke(data["previous"], legacy=True)
                    return self.status(j)
                require(self.backend.inventory(data["previous"]) == data["baseline_hash"], "Rollback bytes changed")
                current = self.backend.current()[0]
                require(current in {data["previous"], data["candidate"]}, "Current outside transaction")
                if j["phase"] != "ROLLED_BACK":
                    j = self.save(data, "ROLLBACK_INTENT", j["candidate_hash"])
                    if current != data["previous"]:
                        self.backend.switch(data["previous"])
                    self.baseline(data)
                    self.backend.smoke(data["previous"], legacy=True)
                    j = self.save(data, "ROLLED_BACK", j["candidate_hash"])
                else:
                    self.baseline(data)
                    self.backend.smoke(data["previous"], legacy=True)
            else:
                require(matching, "Transaction not prepared")
                self.candidate(data, j)
                if op == "activate":
                    require(j["phase"] in {"STAGED", "SWITCHING", "ACTIVE"}, "Activation order invalid")
                    if j["phase"] != "ACTIVE":
                        current = self.backend.current()
                        require(current in {(data["previous"], data["baseline_hash"]),
                                            (data["candidate"], j["candidate_hash"])}, "Unexpected active release")
                        if j["phase"] == "STAGED":
                            self.baseline(data)
                        self.backend.check_assets(data["previous"], data["candidate"])
                        j = self.save(data, "SWITCHING", j["candidate_hash"])
                        self.backend.switch(data["candidate"])
                        self.backend.smoke(data["candidate"])
                        require(self.backend.current() == (data["candidate"], j["candidate_hash"]), "Activation changed")
                        j = self.save(data, "ACTIVE", j["candidate_hash"])
                elif op in {"verify", "commit"}:
                    require(j["phase"] in {"ACTIVE", "COMMITTED"}, "Candidate not active")
                    require(self.backend.current() == (data["candidate"], j["candidate_hash"]), "Candidate no longer active")
                    self.backend.check_assets(data["previous"], data["candidate"])
                    self.backend.smoke(data["candidate"])
                    if op == "commit":
                        j = self.save(data, "COMMITTED", j["candidate_hash"])
            return self.status(j)


def load_verifier(site):
    path = Path("/usr/local/lib/dual-origin") / ("max-release.py" if site == "max" else "front-release.py")
    for p in (path.parent, path):
        s = p.lstat()
        require(s.st_uid == 0 and not stat.S_ISLNK(s.st_mode) and not (s.st_mode & 0o022), "Verifier is not root controlled")
    require(sha(path.read_bytes()) == VERIFIER_HASH[site], "Pinned verifier digest changed")
    spec = importlib.util.spec_from_file_location("pinned_release", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class LiveBackend:
    def __init__(self, site, origin):
        self.site = site
        self.origin = origin
        _, user, root, self.host = SITES[site]
        require(os.getuid() != 0 and pwd.getpwuid(os.getuid()).pw_name == user, "Wrong dedicated account")
        self.base = Path(root)
        self.releases = self.base / "releases"
        self.verifier = load_verifier(site)
        self.pool = self.base / ".dual-origin-assets"

    def lock(self):
        if self.site == "max":
            return self.verifier.deployment_lock(self.base, 30)
        return self.verifier.deployment_lock()

    def target(self, release):
        require(release_ok(self.site, release), "Bad release ID")
        p = self.releases / release
        if self.site == "front":
            p = p / "site"
        require(p.is_dir() and not p.is_symlink() and p.resolve(strict=True) == p, "Invalid release directory")
        return p

    def files(self, release):
        target = self.target(release)
        if self.site == "max":
            files = self.verifier.tree_files(target, os.getuid())
            self.verifier.validate_layout(files, legacy=True)
            return files
        legacy = bool(self.verifier.LEGACY_ID_RE.fullmatch(release))
        self.verifier.verify_release(target.parent, release, legacy=legacy)
        files = {}
        total = 0
        for p in target.rglob("*"):
            if p.is_file():
                total += p.stat().st_size
                require(total <= MAX_TOTAL and len(files) < MAX_FILES, "Stored frontend exceeds budget")
                files[p.relative_to(target).as_posix()] = p.read_bytes()
        return files

    def inventory(self, release):
        return hash_inventory(self.files(release))

    def current(self):
        target = (self.base / "current").resolve(strict=True)
        release = target.name if self.site == "max" else target.parent.name
        require((self.base / "current").is_symlink() and self.target(release) == target, "Unsafe active pointer")
        return release, self.inventory(release)

    def stage(self, tx, raw):
        release = tx["candidate"]
        if self.site == "max":
            require(not os.path.lexists(self.base / self.verifier.PENDING), "Legacy rollback pending")
            meta = self.verifier.provenance(tx["commit"], tx["run"], tx["attempt"])
            files = self.verifier.decode_archive(raw, tx["archive_sha"], meta)
            target = self.verifier.materialize(self.releases, release, files)
            require(self.files(release) == files, "Candidate bytes differ")
        else:
            expected = {}
            total = 0
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                expanded = gz.read(MAX_TOTAL + 1024 * 1024 + 1)
            require(len(expanded) <= MAX_TOTAL + 1024 * 1024, "Frontend expanded archive too large")
            with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as bundle:
                for member in bundle:
                    require(len(expected) < MAX_FILES and member.isfile() and
                            self.verifier.safe_member(member.name) and member.name not in expected, "Unsafe frontend archive")
                    total += member.size
                    require(0 <= member.size <= MAX_TOTAL and total <= MAX_TOTAL, "Frontend archive too large")
                    source = bundle.extractfile(member)
                    require(source is not None, "Missing archive data")
                    with source:
                        item = source.read()
                    if member.name == "manifest.json":
                        def unique(pairs):
                            result = {}
                            for key, value in pairs:
                                require(key not in result, "Duplicate manifest key")
                                result[key] = value
                            return result
                        json.loads(item, object_pairs_hook=unique)
                    expected[member.name] = sha(item)
            del expanded
            p = self.releases / release
            if not os.path.lexists(p):
                fd, name = tempfile.mkstemp(prefix=".dual-upload-", dir=self.releases)
                try:
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(raw)
                        stream.flush()
                        os.fsync(stream.fileno())
                    self.verifier.unpack(Path(name), release)
                finally:
                    os.unlink(name)
            target = self.target(release)
            self.verifier.verify_release(target.parent, release, mandatory_machine=True)
            actual = {}
            for file in target.parent.rglob("*"):
                require(not file.is_symlink(), "Symlink in frontend release")
                if file.is_file():
                    actual[file.relative_to(target.parent).as_posix()] = self.verifier.digest(file)
                else:
                    require(file.is_dir(), "Nonregular release entry")
            require(actual == expected, "Frontend archive differs from staged release")
            target = target.parent
        sync_tree(target)
        fsync_dir(self.releases)
        return self.inventory(release)

    def protect(self, previous, candidate):
        # Admission requires actual prune script to honor both top-level
        # symlinks. No pruning/cleanup is performed by this protocol.
        for marker, release in (("dual-origin-previous", previous), ("dual-origin-candidate", candidate)):
            destination = self.base / marker
            require(not os.path.lexists(destination) or destination.is_symlink(), "Unsafe retention marker")
            with tempfile.TemporaryDirectory(prefix=".dual-pointer-", dir=self.base) as directory:
                temp = Path(directory) / "next"
                temp.symlink_to(self.target(release))
                os.replace(temp, destination)
        fsync_dir(self.base)

    def switch(self, release):
        target = self.target(release)
        if self.site == "max":
            self.verifier.switch(self.base, target)
        else:
            self.verifier.switch(target)
        fsync_dir(self.base)

    def smoke(self, release, legacy=False):
        target = self.target(release)
        if self.site == "max":
            # Keep full canonical apex/WWW checks. On RU the historical origin.*
            # certificate is no longer a live routing dependency. For that host
            # only, route the verifier's technical-origin checks to ru.* and
            # rewrite canonical header expectation by preserving path/content.
            def request(host, path, deadline, method="GET", language=None):
                if host == "origin.maxzolotoy.com" and self.origin == "ru":
                    host = "ru.maxzolotoy.com"
                return self.verifier.http(host, path, deadline, method, language)
            self.verifier.smoke(target, self.files(release), legacy=legacy, request=request)
        else:
            self.verifier.smoke(target)
            if self.origin == "ru":
                # The public fallback is independently configured; validate
                # noindex and exact content against its selected release.
                for path, file in (("/", "index.html"), ("/ru/", "ru/index.html"),
                                   ("/demo/", "demo/index.html"), ("/_release", "release-id.txt")):
                    result = subprocess.run(["curl", "--disable", "--silent", "--show-error", "--fail",
                        "--noproxy", "*", "--proto", "=https", "--tlsv1.2", "--connect-timeout", "3",
                        "--max-time", "8", "--max-filesize", str(MAX_TOTAL), "--include",
                        "--header", "Accept-Encoding: identity", "--resolve", "ru.zolotoy.dev:443:127.0.0.1",
                        "https://ru.zolotoy.dev" + path], capture_output=True, timeout=10, check=True)
                    head, sep, body = result.stdout.partition(b"\r\n\r\n")
                    require(sep and body == (target / file).read_bytes() and
                            b"\r\nx-robots-tag: noindex,nofollow" in head.lower(), "RU fallback mismatch")

    def asset_hosts(self):
        if self.site == "max":
            return [self.host, "ru.maxzolotoy.com" if self.origin == "ru" else "origin.maxzolotoy.com"]
        return [self.host] + (["ru.zolotoy.dev"] if self.origin == "ru" else [])

    def populate_pool(self, assets):
        require(len(assets) <= MAX_FILES and sum(map(len, assets.values())) <= MAX_TOTAL,
                "Asset union too large")
        for name in assets:
            require(re.fullmatch(r"assets/[A-Za-z0-9_][A-Za-z0-9._-]{0,198}", name),
                    "Unsupported public asset name")
        self.pool.mkdir(mode=0o755, exist_ok=True)
        s = self.pool.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and not (s.st_mode & 0o022),
                "Unsafe asset pool directory")
        target = self.pool / "assets"
        target.mkdir(mode=0o755, exist_ok=True)
        s = target.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and not (s.st_mode & 0o022),
                "Unsafe asset pool directory")
        # Existing pool may contain older releases; preserve them, bound disk
        # growth, and never admit a path if the same name ever had other bytes.
        existing = {}
        for file in target.iterdir():
            st = file.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
                    and not (st.st_mode & 0o022), "Unsafe asset pool entry")
            existing["assets/" + file.name] = st.st_size
        require(len(existing.keys() | assets.keys()) <= 4096, "Asset pool inventory budget exceeded")
        remaining = sum(len(data) for name, data in assets.items() if name not in existing)
        require(sum(existing.values()) + remaining <= 256 * 1024 * 1024 and
                shutil.disk_usage(self.pool).free >= remaining + 100 * 1024 * 1024, "Asset pool disk budget exceeded")
        for name, data in assets.items():
            dest = self.pool / name
            if name in existing:
                require(dest.read_bytes() == data, "Historic immutable asset path collision")
        for name, data in assets.items():
            dest = self.pool / name
            if name not in existing:
                # A crash cannot leave a partial file at the public final name.
                fd, temp = tempfile.mkstemp(prefix=".pool-", dir=self.pool)
                try:
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(data)
                        stream.flush()
                        os.fchmod(stream.fileno(), 0o644)
                        os.fsync(stream.fileno())
                    require(not os.path.lexists(dest), "Asset appeared during staging")
                    os.rename(temp, dest)
                    fsync_dir(target)
                finally:
                    if os.path.lexists(temp):
                        os.unlink(temp)
        fsync_dir(self.pool)

    def check_assets(self, previous, candidate):
        old = {n: v for n, v in self.files(previous).items() if n.startswith("assets/")}
        new = {n: v for n, v in self.files(candidate).items() if n.startswith("assets/")}
        # Never publish two distinct byte values under one immutable URL.
        require(all(new[n] == old[n] for n in old.keys() & new.keys()), "Immutable asset collision")
        union = old | new
        # Pool contains only previously verified public assets; never overwrite
        # or delete. A new asset URL must actually work on the old active release
        # before either origin is allowed to switch.
        self.populate_pool(union)
        # Confirm both live public alias configurations actually serve every
        # immutable file, not just its hash on disk.
        deadline = time.monotonic() + 120
        from urllib.parse import quote
        for host in self.asset_hosts():
            for n, expected in union.items():
                remain = deadline - time.monotonic()
                require(remain > 0, "Asset smoke deadline")
                result = subprocess.run(["curl", "--disable", "--silent", "--show-error", "--fail",
                    "--noproxy", "*", "--proto", "=https", "--tlsv1.2", "--connect-timeout", "3",
                    "--max-time", str(min(8, remain)), "--max-filesize", str(MAX_TOTAL),
                    "--header", "Accept-Encoding: identity", "--resolve", f"{host}:443:127.0.0.1",
                    f"https://{host}/" + quote(n, safe="/")], capture_output=True, timeout=min(10, remain), check=True)
                require(result.stdout == expected, "Immutable asset bytes differ")


def inspect_pair(states, expected=None, phase=None, tx=None):
    a, b = states["ru"], states["uk"]
    require((a["current"], a["current_hash"]) == (b["current"], b["current_hash"]), "ORIGIN DIVERGENCE")
    if expected is not None:
        require((a["current"], a["current_hash"]) == expected, "Unexpected active release")
    if phase is not None:
        for record in (a, b):
            j = record["journal"]
            require(j and j["phase"] == phase and j["transaction"] == tx, "Origin transaction phase differs")
        require(a["journal"]["candidate_hash"] == b["journal"]["candidate_hash"], "Candidate digests differ")
    return a


def deploy(site, call, raw, commit, run, attempt, main_tip=lambda: None, public_probe=lambda: None):
    current = {origin: call(origin, "status") for origin in IPS}
    first = inspect_pair(current)
    for record in current.values():
        require(record["journal"] is None or record["journal"]["phase"] in TERMINAL,
                "Unresolved transaction; use explicit recovery")
    data = make_tx(site, commit, run, attempt, sha(raw), first)
    baseline = (data["previous"], data["baseline_hash"])
    main_tip()
    try:
        prepared = {origin: call(origin, "prepare", data, raw) for origin in IPS}
        r = inspect_pair(prepared, baseline, "STAGED", data)
        fingerprint = r["journal"]["candidate_hash"]
        require(fingerprint and HEX.fullmatch(fingerprint), "Missing staged digest")
        # Check main again after the slow upload and before touching pointers.
        main_tip()
        # RU then UK. Neither side is switched until both staged and their
        # exact contents and unchanged baseline are independently confirmed.
        for origin in IPS:
            active = call(origin, "activate", data)
            require((active["current"], active["current_hash"]) == (data["candidate"], fingerprint),
                    "Canary activation differs")
        verified = {origin: call(origin, "verify", data) for origin in IPS}
        inspect_pair(verified, (data["candidate"], fingerprint), "ACTIVE", data)
        public_probe()
        committed = {origin: call(origin, "commit", data) for origin in IPS}
        inspect_pair(committed, (data["candidate"], fingerprint), "COMMITTED", data)
        final = {origin: call(origin, "status") for origin in IPS}
        inspect_pair(final, (data["candidate"], fingerprint), "COMMITTED", data)
        return final
    except BaseException as exc:
        # Keep attempting the other origin when one is unreachable. A missing
        # SSH acknowledgement is NOT evidence that a command did not execute.
        failed = rollback_pair(call, data)
        if failed:
            raise RuntimeError("OUTCOME UNKNOWN; block deploys, reconcile transaction " + data["tx"]) from exc
        raise RuntimeError("DEPLOY FAILED; both baselines verified after rollback") from exc


def rollback_pair(call, tx):
    failed = []
    for origin in IPS:
        try:
            call(origin, "rollback", tx)
        except BaseException:
            failed.append(origin)
    try:
        final = {origin: call(origin, "status") for origin in IPS}
        inspect_pair(final, (tx["previous"], tx["baseline_hash"]))
        for record in final.values():
            j = record["journal"]
            require(j is None or j["phase"] in TERMINAL, "Unresolved journal")
            require(j is None or j["transaction"] != tx or j["phase"] == "ROLLED_BACK", "Not rolled back")
    except BaseException:
        failed.append("verify")
    return failed


def recover(site, call, txid):
    require(HEX.fullmatch(txid), "Explicit transaction digest required")
    records = {origin: call(origin, "status") for origin in IPS}
    matches = [r["journal"]["transaction"] for r in records.values()
               if r["journal"] and r["journal"]["transaction"]["tx"] == txid]
    require(matches and all(t == matches[0] for t in matches), "Recovery transaction unavailable or differs")
    tx = validate(site, matches[0])
    require(not rollback_pair(call, tx), "OUTCOME UNKNOWN; recovery incomplete")
    return {origin: call(origin, "status") for origin in IPS}


class SSH:
    def __init__(self, site, directory):
        self.site = site
        self.user = SITES[site][1]
        self.options = {}
        credentials = {origin: (os.environ.pop(origin.upper() + "_SSH_KEY"),
                                os.environ.pop(origin.upper() + "_KNOWN_HOSTS")) for origin in IPS}
        for origin, address in IPS.items():
            key, known = credentials.pop(origin)
            require(key.strip() and known.strip(), "Missing origin secret")
            k, h = Path(directory) / (origin + "-key"), Path(directory) / (origin + "-known")
            for path, content in ((k, key), (h, known)):
                with path.open("x") as handle:
                    handle.write(content.rstrip("\n") + "\n")
                path.chmod(0o600)
            matched = subprocess.run(["ssh-keygen", "-F", address, "-f", str(h)], capture_output=True,
                                     check=True, timeout=10).stdout.decode()
            entries = [line.split() for line in matched.splitlines() if not line.startswith("#")]
            require(len(entries) == 1 and len(entries[0]) == 3 and entries[0][1] == "ssh-ed25519",
                    "Require exactly one independently pinned ED25519 host key")
            self.options[origin] = ["ssh", "-T", "-F", "/dev/null", "-i", str(k),
                "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "HostKeyAlgorithms=ssh-ed25519",
                "-o", f"UserKnownHostsFile={h}", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ClearAllForwardings=yes",
                "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o", "RequestTTY=no",
                "-o", "ControlMaster=no", "-o", "ConnectTimeout=10", "-o", "ConnectionAttempts=1",
                "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2", f"{self.user}@{address}"]

    def __call__(self, origin, op, data=None, raw=b""):
        request = canonical({"op": op, "transaction": data}) + b"\n"
        result = subprocess.run(self.options[origin], input=request + raw, capture_output=True, timeout=330)
        if result.returncode != 0:
            # Do not log arbitrary remote output or secrets.
            raise RuntimeError(f"{origin}: {op} failed (exit {result.returncode})")
        require(len(result.stdout) < 8192, "Unexpected remote protocol response")
        output = json.loads(result.stdout)
        require(set(output) == {"current", "current_hash", "journal"} and release_ok(self.site, output["current"])
                and HEX.fullmatch(output["current_hash"]), "Invalid remote status")
        return output


def remote(site, origin):
    os.umask(0o022)
    require(os.environ.get("SSH_ORIGINAL_COMMAND", "") == "", "Only fixed forced command is allowed")
    signal.alarm(300)
    line = sys.stdin.buffer.readline(4097)
    require(line.endswith(b"\n") and len(line) <= 4096, "Invalid request")
    request = json.loads(line)
    require(set(request) == {"op", "transaction"}, "Invalid request fields")
    op = request["op"]
    raw = sys.stdin.buffer.read(MAX_RAW + 1)
    require(len(raw) <= MAX_RAW and (op == "prepare" or not raw), "Unexpected upload")
    require(op != "status" or request["transaction"] is None, "Status cannot carry transaction")
    backend = LiveBackend(site, origin)
    with redirect_stdout(sys.stderr):
        result = Engine(site, backend, DiskState(backend.base)).run(op, request["transaction"], raw=raw)
    print(canonical(result).decode(), flush=True)


def check_context(site, commit, run):
    env = os.environ
    require(env.get("GITHUB_REF") == "refs/heads/main" and env.get("GITHUB_SHA") == commit and
            env.get("GITHUB_RUN_ID") == run and env.get("GITHUB_REPOSITORY") == "Officialsayp/" + SITES[site][0]
            and env.get("GITHUB_EVENT_NAME") in {"push", "workflow_dispatch"}, "Unauthorized runner context")
    if site == "max":
        require(env["GITHUB_EVENT_NAME"] == "push", "Max deploy is main-push only")


def public_check(site, raw, commit, run, attempt):
    # Independent ordinary DNS/TLS check, after both direct origin probes and
    # before commit. No header forcing of the country, no insecure TLS.
    expected = {}
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
        expanded = gz.read(MAX_TOTAL + 1024 * 1024 + 1)
    require(len(expanded) <= MAX_TOTAL + 1024 * 1024, "Archive expanded bound")
    wanted = {"site/en/index.html", "site/ru/index.html"} if site == "max" else {
        "site/index.html", "site/ru/index.html", "site/release-id.txt"}
    with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as bundle:
        for member in bundle:
            if member.name in wanted:
                require(member.isfile() and member.name not in expected and member.size <= MAX_TOTAL,
                        "Unsafe public smoke member")
                source = bundle.extractfile(member)
                with source:
                    expected[member.name] = source.read()
    require(set(expected) == wanted, "Missing public smoke fixtures")
    def get(url, body, noindex=False, redirect=None):
        output = subprocess.run(["curl", "--disable", "--silent", "--show-error", "--http1.1",
             "--noproxy", "*", "--proto", "=https", "--tlsv1.2", "--connect-timeout", "6",
             "--max-time", "15", "--max-filesize", str(MAX_TOTAL), "--include",
             "--header", "Accept-Encoding: identity", url], capture_output=True, timeout=16, check=True).stdout
        head, sep, data = output.partition(b"\r\n\r\n")
        require(sep, "Malformed public HTTP")
        lines = head.decode("iso-8859-1").split("\r\n")
        status = lines[0].split()[1]
        headers = {}
        for line in lines[1:]:
            name, value = line.split(":", 1)
            headers.setdefault(name.lower(), []).append(value.strip())
        if redirect is not None:
            require(status == "308" and headers.get("location") == [redirect], "Public redirect changed")
        else:
            require(status == "200" and body == data, "Public edge bytes differ")
            if noindex:
                require(headers.get("x-robots-tag") and all("noindex" in h for h in headers["x-robots-tag"]),
                        "Fallback noindex absent")
            else:
                require("x-robots-tag" not in headers, "Unexpected public noindex")
    if site == "max":
        for host in ("maxzolotoy.com", "origin.maxzolotoy.com", "ru.maxzolotoy.com"):
            for lang in ("en", "ru"):
                get(f"https://{host}/{lang}/", expected[f"site/{lang}/index.html"], noindex=host!="maxzolotoy.com")
        get("https://www.maxzolotoy.com/en/?b2=1", b"", redirect="https://maxzolotoy.com/en/?b2=1")
    else:
        for host in ("zolotoy.dev", "ru.zolotoy.dev"):
            for path, file in (("/", "index.html"), ("/ru/", "ru/index.html")):
                get("https://" + host + path, expected["site/"+file], noindex=host!="zolotoy.dev")
            # /_release deliberately has noindex even on the apex.
            get("https://" + host + "/_release", (f"{commit}-{run}-{attempt}\n").encode(), noindex=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    for mode in ("remote", "deploy", "recover"):
        p = sub.add_parser(mode)
        p.add_argument("site", choices=SITES)
        if mode == "remote":
            p.add_argument("origin", choices=IPS)
        elif mode == "deploy":
            p.add_argument("archive", type=Path)
            p.add_argument("archive_sha")
            p.add_argument("commit")
            p.add_argument("run")
            p.add_argument("attempt")
        else:
            p.add_argument("txid")
            p.add_argument("--confirm-rollback", required=True, choices=["YES"])
    args = parser.parse_args()
    if args.mode == "remote":
        remote(args.site, args.origin)
        return
    os.umask(0o077)
    if args.mode == "deploy":
        check_context(args.site, args.commit, args.run)
        require(args.archive.is_file() and not args.archive.is_symlink() and
                args.archive.stat().st_size <= MAX_RAW, "Invalid archive file")
        raw = args.archive.read_bytes()
        require(sha(raw) == args.archive_sha, "Archive SHA mismatch")
    with tempfile.TemporaryDirectory(prefix="dual-origin-") as directory:
        call = SSH(args.site, directory)
        if args.mode == "deploy":
            def tip():
                actual = subprocess.run(["git", "ls-remote", "--exit-code",
                    "https://github.com/Officialsayp/" + SITES[args.site][0] + ".git", "refs/heads/main"],
                    capture_output=True, text=True, timeout=20, check=True).stdout.split()
                require(actual == [args.commit, "refs/heads/main"], "Obsolete main commit")
            result = deploy(args.site, call, raw, args.commit, args.run, args.attempt, tip,
                            lambda: public_check(args.site, raw, args.commit, args.run, args.attempt))
        else:
            result = recover(args.site, call, args.txid)
        print(canonical(result).decode())


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("Dual-origin transaction failed:", str(exc), file=sys.stderr)
        sys.exit(1)
