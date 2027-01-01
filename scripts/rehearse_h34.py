#!/usr/bin/env python3
"""H3/H4 synthetic-only, offline, unprivileged crash-recovery laboratory.

The lab is created by prepare; it accepts no recovered production files, real
host paths, network endpoints or operator keys. No service is ever started.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import shutil
import signal
import stat
import tempfile

import h34_fixture as fixture
import h34_evidence as evidence
import restore_nginx as nginx

PREFIX = "hostkey-h34-synth-"
BASE = Path("/var/tmp").resolve()
LIMIT = 64 * 1024 * 1024
UID = os.geteuid()
GID = os.getegid()
ERROR = ValueError


def require(ok, message):
    if not ok:
        raise ERROR(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON key")
        result[key] = value
    return result


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_json(path, value, *, fault_point=None):
    """Fsync data before rename, then containing directory; orphan temp is inert."""
    fd, temp = tempfile.mkstemp(prefix=".h34-journal-tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encode(value))
            stream.flush()
            os.fsync(stream.fileno())
        if fault_point:
            fault(fault_point)
        os.replace(temp, path)
        fsync_dir(path.parent)
    finally:
        if os.path.lexists(temp):
            os.unlink(temp)


def relative(path):
    require(isinstance(path, str) and path and not path.startswith("/")
            and all(x not in {"", ".", ".."} for x in path.split("/"))
            and "\\" not in path and "\x00" not in path
            and PurePosixPath(path).as_posix() == path, "Unsafe path")
    return path


def node(path, *, kind=None, mode=None):
    info = path.lstat()
    require(info.st_uid == UID and info.st_gid == GID, "Unexpected lab ownership")
    require(kind is None or kind(info.st_mode), "Unexpected file type")
    require(mode is None or stat.S_IMODE(info.st_mode) == mode, "Unexpected mode")
    require(not stat.S_ISREG(info.st_mode) or info.st_nlink == 1, "Hardlink refused")
    return info


def canonical_dir(path, mode=None):
    require(path.is_absolute() and path.resolve(strict=True) == path, "Noncanonical directory")
    return node(path, kind=stat.S_ISDIR, mode=mode)


def identity(path):
    info = canonical_dir(path)
    return [info.st_dev, info.st_ino, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)]


def lab_path(path):
    require(UID != 0, "Synthetic lab refuses root")
    require(path.is_absolute() and path.parent == BASE and
            re.fullmatch(PREFIX + r"[A-Za-z0-9_-]{8}", path.name), "Not a dedicated lab")
    canonical_dir(path, 0o700)
    return path


def secure_path(lab, rel):
    parts = relative(rel).split("/")
    current = lab
    for part in parts[:-1]:
        current /= part
        canonical_dir(current)
    return current / parts[-1]


def snapshot(path):
    """Exact inode, ownership, mode, relative paths and content; never follow links."""
    if not os.path.lexists(path):
        return None
    rows = {}
    total = 0
    base_dev = path.lstat().st_dev

    def visit(p, rel):
        nonlocal total
        s = node(p)
        require(s.st_dev == base_dev, "Nested filesystem refused")
        row = {"dev": s.st_dev, "ino": s.st_ino, "uid": s.st_uid, "gid": s.st_gid,
               "mode": stat.S_IMODE(s.st_mode)}
        if stat.S_ISLNK(s.st_mode):
            row.update(kind="link", target=os.readlink(p))
        elif stat.S_ISDIR(s.st_mode):
            require(p.resolve(strict=True) == p, "Symlinked directory")
            row["kind"] = "dir"
            for child in sorted(p.iterdir()):
                name = (rel + "/" if rel != "." else "") + child.name
                relative(name)
                visit(child, name)
        elif stat.S_ISREG(s.st_mode):
            require(s.st_size <= LIMIT, "Synthetic file exceeds limit")
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                before = os.fstat(stream.fileno())
                raw = stream.read(LIMIT + 1)
                after = os.fstat(stream.fileno())
            require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                    == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                    and (s.st_dev, s.st_ino, s.st_size) == (before.st_dev, before.st_ino, before.st_size)
                    and len(raw) == s.st_size, "File changed during verification")
            total += len(raw)
            row.update(kind="file", bytes=len(raw), sha256=digest(raw))
        else:
            raise ERROR("Special file refused")
        rows[rel] = row
        require(total <= LIMIT and len(rows) <= 4096, "Synthetic inventory exceeds bounds")

    visit(path, ".")
    return rows


def read_private(path):
    node(path, kind=stat.S_ISREG, mode=0o600)
    require(path.stat().st_size <= LIMIT, "Oversized JSON")
    raw = path.read_bytes()
    return raw, json.loads(raw, object_pairs_hook=unique)


def host():
    machine = Path("/etc/machine-id")
    return {"hostname": os.uname().nodename, "machine": digest(machine.read_bytes()),
            "uid": UID, "gid": GID}


def operations():
    """Fixed allowlist; manifest cannot introduce a new target or role."""
    ops = []

    def op(group, src, dst, role):
        ops.append({"phase": group, "src": src, "dst": dst, "role": role})

    for name in fixture.NAMES:
        op("tls-archive", "pool/archive-" + name, "root/etc/letsencrypt/archive/" + name, "root")
        op("tls-live", "pool/live-" + name, "root/etc/letsencrypt/live/" + name, "root")
    for name in fixture.NGINX:
        op("nginx-prior", "root/etc/nginx/" + name, "old/" + name, "root")
        op("nginx-reviewed", "pool/nginx-" + name, "root/etc/nginx/" + name, "root")
    op("release", "pool/saypix", "root/" + fixture.SAY_DIR, "deploy")
    op("release", "pool/zolotoy", "root/" + fixture.ZOL_DIR, "zolotoyprod")
    op("lock", "pool/say-lock", "root/var/www/maxzolotoy/releases/.deploy-maxzolotoy.lock", "deploy")
    op("lock", "pool/zol-lock", "root/var/www/zolotoy-dev-production/releases/.deploy-production.lock", "zolotoyprod")
    op("current", "pool/say-current", "root/var/www/maxzolotoy/current", "deploy")
    op("current", "pool/zol-current", "root/var/www/zolotoy-dev-production/current", "zolotoyprod")
    return ops


def role_layout(tree, *, dir_mode=0o755, file_mode=0o644):
    for p in (tree, *tree.rglob("*")):
        require(not p.is_symlink(), "Unexpected release link")
        if p.is_dir():
            p.chmod(dir_mode)
        else:
            node(p, kind=stat.S_ISREG)
            p.chmod(file_mode)


def pinned(source):
    result = {}
    for filename, expected in fixture.PINS.items():
        p = source / "verifiers" / filename
        node(p, kind=stat.S_ISREG, mode=0o600)
        require(digest(p.read_bytes()) == expected, "Pinned code mismatch")
        if filename != "smoke.py":
            result[filename] = runpy.run_path(str(p))
    return result


def verify_releases(source, say, zol):
    mods = pinned(source)
    sm, zm = mods["saypix-release.py"], mods["production-remote.py"]
    sm["validate_layout"](sm["tree_files"](say, UID))
    zm["verify_release"](zol, fixture.ZOL, mandatory_machine=True)
    require(digest((zol / "smoke.py").read_bytes()) == fixture.PINS["smoke.py"], "Unpinned archive smoke")
    for folder in (say, zol):
        for p in (folder, *folder.rglob("*")):
            node(p, kind=stat.S_ISDIR if p.is_dir() else stat.S_ISREG,
                 mode=0o755 if p.is_dir() else 0o644)


def sync_tree(path):
    for p in sorted(path.rglob("*"), key=lambda p: len(p.parts), reverse=True):
        if p.is_symlink():
            continue
        if p.is_dir():
            fsync_dir(p)
        else:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    fsync_dir(path)


def prepare(verifiers):
    require(UID != 0, "Synthetic lab refuses root")
    lab = Path(tempfile.mkdtemp(prefix=PREFIX, dir=BASE))
    lab_path(lab)
    try:
        return prepare_in(lab, verifiers)
    except Exception:
        # This is only the newly allocated synthetic lab; no committed inputs.
        shutil.rmtree(lab)
        raise


def prepare_in(lab, verifiers):
    source, root, pool, old = (lab / part for part in ("source", "root", "pool", "old"))
    say, zol, archive_sha = fixture.prepare_source(source, verifiers)
    for p in (root, pool, old):
        p.mkdir(mode=0o700)
    for name in ("etc/nginx", "etc/letsencrypt/archive", "etc/letsencrypt/live",
                 "var/www/maxzolotoy/releases", "var/www/zolotoy-dev-production/releases",
                 "var/www/zolotoy-dev/releases", "var/backups/site-recovery"):
        (root / name).mkdir(parents=True, mode=0o700)
    # Enforce IaC role/path model; actual OS ownership remains the unprivileged lab user.
    for name in ("var/www/maxzolotoy", "var/www/maxzolotoy/releases",
                 "var/www/zolotoy-dev-production", "var/www/zolotoy-dev-production/releases"):
        (root / name).chmod(0o755)
    for name in fixture.NGINX:
        fixture.put(root / "etc/nginx" / name, ("# prior synthetic " + name + "\n").encode(), 0o644)
    fixture.put(root / "etc/nginx/mime.types", b"# unrelated package file\n", 0o644)
    nginx.assert_new_host(root)
    # Existing restore_nginx apply/rollback checks are exercised on a disposable
    # candidate, using an explicitly structural validator (NOT nginx -t).
    candidate = lab / "candidate"
    shutil.copytree(root, candidate)
    plan = nginx.load_plan(source / "configs", source / "nginx-plan.json")
    def validator():
        return all(nginx.sha256(nginx.normal_parent_path(candidate, rel)) == expected
                   for rel, _, expected in plan)
    nginx.apply_reviewed(source / "configs", source / "nginx-plan.json", candidate,
                         candidate / "var/backups/site-recovery", validator)
    require(validator(), "Reviewed candidate validation failed")
    shutil.rmtree(candidate)

    shutil.copytree(source / "web/saypix", pool / "saypix")
    (pool / "zolotoy").mkdir(mode=0o700)
    shutil.copytree(source / "web/zolotoy", pool / "zolotoy/site")
    for part in ("manifest.json", "smoke.py"):
        shutil.copyfile(source / "extras/files" / fixture.ZOL_DIR / part, pool / "zolotoy" / part)
    role_layout(pool / "saypix")
    role_layout(pool / "zolotoy")
    verify_releases(source, pool / "saypix", pool / "zolotoy")
    fingerprints = {}
    for name in fixture.NAMES:
        archive, live = pool / ("archive-" + name), pool / ("live-" + name)
        shutil.copytree(source / "extras/files/etc/letsencrypt/archive" / name, archive)
        role_layout(archive, dir_mode=0o700, file_mode=0o644)
        (archive / "privkey1.pem").chmod(0o600)
        live.mkdir(mode=0o700)
        for part in fixture.PARTS:
            (live / (part + ".pem")).symlink_to(f"../../archive/{name}/{part}1.pem")
        fingerprints[name] = fixture.verify_tls(archive, source / "ca.pem", name)
    for name in fixture.NGINX:
        fixture.put(pool / ("nginx-" + name), (source / "configs/etc/nginx" / name).read_bytes(), 0o644)
    for name in ("say-lock", "zol-lock"):
        fixture.put(pool / name, b"")
    (pool / "say-current").symlink_to("releases/" + fixture.SAY)
    (pool / "zol-current").symlink_to("releases/" + fixture.ZOL + "/site")
    fixture.dump(source / "h4-contract.json", evidence.build(say, zol, fixture.IDS, fingerprints))
    # Preserve unrelated files and bind exact existing parent identities.
    ops = operations()
    locations = {op[k] for op in ops for k in ("src", "dst")}
    parents = set()
    for rel in locations:
        for parent in PurePosixPath(rel).parents:
            if str(parent) != ".":
                parents.add(str(parent))
    initial = {rel: snapshot(secure_path(lab, rel)) for rel in sorted(locations)}
    manifest = {"schema": 1, "scope": "synthetic-only", "host": host(),
                "lab": identity(lab), "root": identity(root), "stage": identity(source),
                "source": snapshot(source), "parent_ids": {p: identity(lab / p) for p in sorted(parents)},
                "static_children": {p: sorted(child.name for child in (lab / p).iterdir()
                                                if p + "/" + child.name not in locations)
                                    for p in sorted(parents)},
                "release_ids": fixture.IDS, "archive_sha256": archive_sha, "roles": fixture.ROLE_IDS,
                "ops": ops, "initial": initial, "unrelated": snapshot(root / "etc/nginx/mime.types"),
                "live_pass": False}
    fixture.dump(lab / "manifest.json", manifest)
    msha = digest((lab / "manifest.json").read_bytes())
    fixture.put(lab / "lock", b"")
    atomic_json(lab / "journal.json", {"schema": 1, "manifest_sha256": msha, "events": []})
    sync_tree(lab)
    return lab, msha


@contextlib.contextmanager
def locked(lab):
    path = lab / "lock"
    node(path, kind=stat.S_ISREG, mode=0o600)
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(os.fstat(fd).st_ino == path.lstat().st_ino, "Lock replaced")
        yield
    finally:
        os.close(fd)


def load(lab, expected):
    require(re.fullmatch(r"[a-f0-9]{64}", expected), "Expected manifest SHA required")
    raw, m = read_private(lab / "manifest.json")
    require(digest(raw) == expected and m["schema"] == 1 and m["scope"] == "synthetic-only"
            and m["live_pass"] is False and m["ops"] == operations() and m["release_ids"] == fixture.IDS
            and m["roles"] == fixture.ROLE_IDS, "Manifest mismatch")
    require(m["lab"] == identity(lab) and m["root"] == identity(lab / "root")
            and m["stage"] == identity(lab / "source") and m["host"] == host(), "Host/lab/stage identity drift")
    require(m["source"] == snapshot(lab / "source"), "Immutable source drift")
    for rel, expected_id in m["parent_ids"].items():
        parent = secure_path(lab, rel)
        require(identity(parent) == expected_id, "Destination parent drift")
        static = sorted(child.name for child in parent.iterdir() if rel + "/" + child.name not in m["initial"])
        require(static == m["static_children"][rel], "Unexpected sibling in a managed directory")
    require(m["unrelated"] == snapshot(lab / "root/etc/nginx/mime.types"), "Unrelated baseline drift")
    require(not os.path.lexists(lab / "root/var/www/zolotoy-dev/releases/current")
            and not os.path.lexists(lab / "root/var/www/maxzolotoy/rollback-pending"), "Unexpected live/staging state")
    nginx.load_plan(lab / "source/configs", lab / "source/nginx-plan.json")
    _, j = read_private(lab / "journal.json")
    require(type(j.get("schema")) is int and j["schema"] == 1 and j.get("manifest_sha256") == expected and isinstance(j.get("events"), list),
            "Stale journal identity")
    return m, j


def projected(m, cursor):
    state = dict(m["initial"])
    for op in m["ops"][:cursor]:
        require(state[op["src"]] is not None and state[op["dst"]] is None, "Invalid manifest move sequence")
        state[op["dst"]], state[op["src"]] = state[op["src"]], None
    return state


def journal_state(m, j):
    cursor, pending, backwards = 0, None, False
    for event in j["events"]:
        require(isinstance(event, dict) and ("index" not in event or type(event["index"]) is int), "Invalid journal event")
        if event == {"kind": "begin-rollback"}:
            require(not backwards and pending is None, "Invalid rollback transition")
            backwards = True
            continue
        idx = cursor - 1 if backwards else cursor
        require(0 <= idx < len(m["ops"]), "Journal cursor outside operation range")
        expected = {"index": idx, "phase": m["ops"][idx]["phase"],
                    "direction": "rollback" if backwards else "forward"}
        if event == {"kind": "intent", **expected}:
            require(pending is None, "Duplicate intent")
            pending = expected
        elif event in ({"kind": "result", "outcome": "moved", **expected},
                       {"kind": "result", "outcome": "aborted", **expected}):
            require(pending == expected, "Result without matching intent")
            if event["outcome"] == "moved":
                cursor += -1 if backwards else 1
            pending = None
        else:
            raise ERROR("Invalid/stale journal event")
    return cursor, pending, backwards


def actual(lab, m):
    return {rel: snapshot(secure_path(lab, rel)) for rel in m["initial"]}


def identify_state(lab, m, j):
    cursor, pending, backwards = journal_state(m, j)
    observed = actual(lab, m)
    if observed == projected(m, cursor):
        return cursor, pending, backwards, False
    if pending and observed == projected(m, cursor + (-1 if backwards else 1)):
        return cursor, pending, backwards, True
    raise ERROR("Installed content/metadata or stale journal drift")


def checkpoint(lab, j, event):
    j["events"].append(event)
    suffix = f'{event.get("direction", "rollback")}:{event.get("index", "begin")}'
    atomic_json(lab / "journal.json", j, fault_point="journal-temp:" + event["kind"] + ":" + suffix)


def fault(point):
    """Test-only real process death; has no effect unless explicitly requested."""
    if os.environ.get("H34_TEST_KILL") == point:
        os.kill(os.getpid(), signal.SIGKILL)


def move(lab, op, backwards, tag):
    src, dst = (op["dst"], op["src"]) if backwards else (op["src"], op["dst"])
    src, dst = secure_path(lab, src), secure_path(lab, dst)
    require(os.path.lexists(src) and not os.path.lexists(dst), "Move would overwrite data")
    # Linux RENAME_NOREPLACE prevents an unexpected destination from being
    # overwritten even between preflight and rename. Fail closed if unavailable.
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    require(rename is not None, "renameat2 unavailable")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(src), -100, os.fsencode(dst), 1) != 0:
        raise OSError(ctypes.get_errno(), "Exclusive atomic rename failed")
    fault("renamed:" + tag)
    fsync_dir(src.parent)
    if dst.parent != src.parent:
        fsync_dir(dst.parent)


def validate_ready(lab, *, first=False):
    """Both installed releases validated BEFORE either current is switched."""
    root, source = lab / "root", lab / "source"
    if first:
        nginx.assert_new_host(root)
    verify_releases(source, root / fixture.SAY_DIR, root / fixture.ZOL_DIR)
    for rel, _, expected in nginx.load_plan(source / "configs", source / "nginx-plan.json"):
        dest = nginx.normal_parent_path(root, rel)
        nginx.safe_file(dest)
        node(dest, kind=stat.S_ISREG, mode=0o644)
        require(nginx.sha256(dest) == expected, "Reviewed installed Nginx hash drift")
    for name in fixture.NAMES:
        archive, live = (root / "etc/letsencrypt" / part / name for part in ("archive", "live"))
        canonical_dir(archive, 0o700)
        canonical_dir(live, 0o700)
        require({p.name for p in archive.iterdir()} == {p + "1.pem" for p in fixture.PARTS}
                and {p.name for p in live.iterdir()} == {p + ".pem" for p in fixture.PARTS}, "Lineage inventory drift")
        for part in fixture.PARTS:
            target = archive / (part + "1.pem")
            link = live / (part + ".pem")
            node(target, kind=stat.S_ISREG, mode=0o600 if part == "privkey" else 0o644)
            node(link, kind=stat.S_ISLNK)
            require(os.readlink(link) == f"../../archive/{name}/{part}1.pem"
                    and link.resolve(strict=True) == target, "Same-lineage link mismatch")
        fixture.verify_tls(archive, source / "ca.pem", name)
    for name, lock in (("maxzolotoy", ".deploy-maxzolotoy.lock"),
                       ("zolotoy-dev-production", ".deploy-production.lock")):
        node(root / "var/www" / name / "releases" / lock, kind=stat.S_ISREG, mode=0o600)


def settle(lab, m, j, cursor, pending, backwards, moved, *, abort=False):
    if pending is None:
        return
    index = pending["index"]
    tag = pending["direction"] + ":" + str(index)
    if not moved and not abort:
        if not backwards and m["ops"][index]["phase"] == "current":
            validate_ready(lab, first=index == len(m["ops"]) - 2)
        move(lab, m["ops"][index], backwards, tag)
        fault("moved:" + tag)
        require(actual(lab, m) == projected(m, cursor + (-1 if backwards else 1)),
                "Mutation result differs from intent")
        moved = True
    elif moved:
        # A previous process may have died before its directory fsyncs.
        for key in ("src", "dst"):
            fsync_dir(secure_path(lab, m["ops"][index][key]).parent)
    checkpoint(lab, j, {"kind": "result", "outcome": "moved" if moved else "aborted", **pending})
    fault("result:" + tag)


def operate(lab, expected, action):
    lab = lab_path(lab)
    with locked(lab):
        m, j = load(lab, expected)
        cursor, pending, backwards, moved = identify_state(lab, m, j)
        if action == "status":
            state = ("ROLLED_BACK" if backwards and cursor == 0 and not pending else
                     "REHEARSED" if not backwards and cursor == len(m["ops"]) and not pending else "PARTIAL")
            return {"scope": "synthetic-only", "state": state, "cursor": cursor, "pending": pending,
                    "pending_moved": moved, "rollback": backwards, "total": len(m["ops"]),
                    "service_start_allowed": False, "live_pass": False}
        require(action in {"resume", "rollback"}, "Unknown action")
        if action == "resume":
            require(not backwards, "Rollback already initiated; use rollback")
        elif not backwards:
            settle(lab, m, j, cursor, pending, backwards, moved, abort=True)
            checkpoint(lab, j, {"kind": "begin-rollback"})
        while True:
            # Rebind exact source/host/stage/parents + complete move inventory
            # before each durable intent/move. No other lab writer is permitted.
            m, j = load(lab, expected)
            cursor, pending, backwards, moved = identify_state(lab, m, j)
            if pending is not None:
                settle(lab, m, j, cursor, pending, backwards, moved)
                continue
            if (not backwards and cursor == len(m["ops"])) or (backwards and cursor == 0):
                break
            idx = cursor - 1 if backwards else cursor
            intent = {"index": idx, "phase": m["ops"][idx]["phase"],
                      "direction": "rollback" if backwards else "forward"}
            checkpoint(lab, j, {"kind": "intent", **intent})
            fault("intent:" + intent["direction"] + ":" + str(idx))
        if not backwards:
            validate_ready(lab)
            for relative_path, target in (("var/www/maxzolotoy/current", fixture.SAY_DIR),
                                          ("var/www/zolotoy-dev-production/current", fixture.ZOL_DIR + "/site")):
                require((lab / "root" / relative_path).resolve(strict=True) == lab / "root" / target,
                        "Current points outside exact installed release")
        else:
            nginx.assert_new_host(lab / "root")
        return {"scope": "synthetic-only", "result": "ROLLED_BACK" if backwards else "REHEARSED",
                "completed": cursor, "operations": len(m["ops"]), "service_start_allowed": False,
                "nginx_t": "NOT_RUN", "live_pass": False}


def validate_evidence(lab, expected, supplied):
    lab = lab_path(lab)
    with locked(lab):
        m, j = load(lab, expected)
        cursor, pending, backwards, _ = identify_state(lab, m, j)
        require(cursor == len(m["ops"]) and not pending and not backwards, "H3 incomplete")
        validate_ready(lab)
        _, contract = read_private(lab / "source/h4-contract.json")
        require(supplied == lab / "evidence.json", "Evidence must be the fixed lab-local file")
        _, observation = read_private(supplied)
        return evidence.validate(contract, observation)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--verifiers", type=Path, required=True)
    for action in ("resume", "rollback", "status", "validate-evidence"):
        p = sub.add_parser(action)
        p.add_argument("--lab", type=Path, required=True)
        p.add_argument("--manifest-sha", required=True)
        if action == "validate-evidence":
            p.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.action == "prepare":
            lab, sha = prepare(args.verifiers)
            result = {"lab": str(lab), "manifest_sha256": sha, "scope": "synthetic-only",
                      "live_pass": False}
        elif args.action == "validate-evidence":
            result = validate_evidence(args.lab, args.manifest_sha, args.evidence)
        else:
            result = operate(args.lab, args.manifest_sha, args.action)
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, nginx.RestoreError,
            fixture.recovery.RecoveryError, fixture.subprocess.SubprocessError) as exc:
        print(json.dumps({"result": "REFUSED", "reason": type(exc).__name__, "live_pass": False}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
