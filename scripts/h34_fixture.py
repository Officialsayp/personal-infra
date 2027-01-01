"""Generate fake-only H3 source; no private material imported from outside lab."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

import recovery_archive as recovery
import recover_web_releases as web
import stage_hostkey_extras as extras
import rehearse_independent_recovery as drill
import restore_nginx as nginx
from review_certbot_systemd import PRODUCTION_CERT_NAMES as NAMES

SAY = "50dd546026be072cd76e5234576df3a290007d57"
ZOL = "91b99a769221ac3f57fdd15f3a58e47d3f849293-51239890474-1"
IDS = {"saypix": SAY, "zolotoy": ZOL}
SAY_DIR = "var/www/maxzolotoy/releases/" + SAY
ZOL_DIR = "var/www/zolotoy-dev-production/releases/" + ZOL
NGINX = ("nginx.conf", "zolotoy-routes.conf", "zolotoy-routes.js", "default-reject.conf")
PINS = {
    "saypix-release.py": "2c85b1c3100cddb6a5a5fbd0aad4655f6b9890fe138c2a1e76b292becc9b0b01",
    "production-remote.py": "be051404920c33441cc19c2c6d26bcf92998c3950d250cc3f69fa0697d914f1c",
    "smoke.py": "edd10b8b1eef91c561d34c46cb841da21e288f122db4b9591baba5ed82627b03",
}
PARTS = ("cert", "chain", "fullchain", "privkey")
ROLE_IDS = {"root": 0, "deploy": 15001, "zolotoyprod": 15002}


def role(path):
    if path.startswith("var/www/maxzolotoy/"):
        return "deploy"
    if path.startswith("var/www/zolotoy-dev-production/"):
        return "zolotoyprod"
    return "root"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def put(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.open("xb") as out:
        out.write(data)
    path.chmod(mode)


def dump(path, value):
    put(path, json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def ssl(*args):
    """Only OpenSSL offline commands, no s_client or network."""
    if args[0] not in {"req", "x509", "pkey", "verify"}:
        raise ValueError("Unexpected OpenSSL command")
    return subprocess.run(["openssl", *map(str, args)], check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=15).stdout


def fake_tls(tmp):
    """Fresh local EC CA + intermediate + four leaf certs, never trusted globally."""
    ca, cak = tmp / "ca.pem", tmp / "ca.key"
    inter, ik, csr = tmp / "inter.pem", tmp / "inter.key", tmp / "inter.csr"
    ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-noenc", "-keyout", cak, "-out", ca, "-subj", "/CN=H34 SYNTHETIC ROOT",
        "-days", "2", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    ssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-noenc", "-keyout", ik, "-out", csr, "-subj", "/CN=H34 SYNTHETIC INTERMEDIATE")
    ext = tmp / "inter.ext"
    put(ext, b"basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n")
    ssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", cak, "-set_serial", "100",
        "-days", "2", "-extfile", ext, "-out", inter)
    files = {}
    for index, name in enumerate(NAMES, 101):
        key, req, cert, ext = (tmp / (name + suffix) for suffix in (".key", ".csr", ".pem", ".ext"))
        ssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-noenc", "-keyout", key, "-out", req, "-subj", "/CN=" + name)
        put(ext, ("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                  "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:" + name + "\n").encode())
        ssl("x509", "-req", "-in", req, "-CA", inter, "-CAkey", ik, "-set_serial", str(index),
            "-days", "1", "-extfile", ext, "-out", cert)
        for part, data in zip(PARTS, (cert.read_bytes(), inter.read_bytes(),
                                     cert.read_bytes() + inter.read_bytes(), key.read_bytes())):
            files[f"etc/letsencrypt/archive/{name}/{part}1.pem"] = (data, 0o600 if part == "privkey" else 0o644)
    return ca.read_bytes(), files


def verify_tls(archive, ca, name):
    """Check exact SAN, leaf/key pubkey, chain and fullchain bytes."""
    cert, chain, full, key = [archive / (p + "1.pem") for p in PARTS]
    if full.read_bytes() != cert.read_bytes() + chain.read_bytes():
        raise ValueError("Fullchain mismatch")
    if cert.read_bytes().count(b"-----BEGIN CERTIFICATE-----") != 1 or chain.read_bytes().count(b"-----BEGIN CERTIFICATE-----") != 1:
        raise ValueError("Unexpected certificate multiplicity")
    if ssl("x509", "-in", cert, "-noout", "-pubkey") != ssl("pkey", "-in", key, "-pubout"):
        raise ValueError("Key mismatch")
    san = ssl("x509", "-in", cert, "-noout", "-ext", "subjectAltName").decode().splitlines()
    if len(san) != 2 or san[1].strip() != "DNS:" + name:
        raise ValueError("Exact SAN mismatch")
    ssl("verify", "-no-CAfile", "-no-CApath", "-no-CAstore", "-CAfile", ca,
        "-untrusted", chain, "-purpose", "sslserver", "-verify_hostname", name, cert)
    return sha(ssl("x509", "-in", cert, "-outform", "DER"))


def site_bytes(verifiers):
    """Satisfy real pinned verifier layout with original synthetic HTML."""
    import runpy
    saymod = runpy.run_path(str(verifiers / "saypix-release.py"))
    zolmod = runpy.run_path(str(verifiers / "production-remote.py"))
    say = {name: b"synthetic\n" for name in saymod["ROOT_FILES"]}
    say["assets/app.js"] = b"/* synthetic */\n"
    for lang in ("ru", "en"):
        url = f"https://maxzolotoy.com/{lang}/index.md"
        say[f"{lang}/index.html"] = (f'<html lang="{lang}"><link rel="alternate" type="text/markdown" href="{url}">'
                                       f'<main id="main-{lang}"><script src="/assets/app.js"></script>synthetic {lang}</main></html>').encode()
        say[f"{lang}/index.md"] = f"# synthetic {lang}\n".encode()
    say["llms.txt"] = b"https://maxzolotoy.com/ru/index.md\nhttps://maxzolotoy.com/en/index.md\n"
    zol = {name: b"# synthetic\n" for name in zolmod["MARKDOWN_FILES"]}
    for name in zolmod["MARKDOWN_FILES"]:
        html = name.removesuffix(".md") + ".html"
        zol[html] = (f'<html lang="{"ru" if name.startswith("ru/") else "en"}"><link rel="alternate" '
                     f'type="text/markdown" href="https://zolotoy.dev/{name}">synthetic</html>').encode()
    for name in ("llms.txt", "robots.txt", "sitemap.xml", "demo/index.html", "demo/mockServiceWorker.js"):
        zol[name] = b"synthetic\n"
    zol["release-id.txt"] = (ZOL + "\n").encode()
    return say, zol


def prepare_source(source, pinned):
    source.mkdir(mode=0o700)
    verified = source / "verifiers"
    for name, digest in PINS.items():
        p = pinned / name
        raw = p.read_bytes()
        if sha(raw) != digest:
            raise ValueError("Pinned verifier bytes differ")
        put(verified / name, raw)
    say, zol = site_bytes(verified)
    tls = source / "fake-ca"
    tls.mkdir(mode=0o700)
    ca, files = fake_tls(tls)
    shutil.rmtree(tls)  # only newly generated synthetic key material
    put(source / "ca.pem", ca)
    files.update({SAY_DIR + "/" + k: (v, 0o644) for k, v in say.items()})
    files.update({ZOL_DIR + "/site/" + k: (v, 0o644) for k, v in zol.items()})
    smoke = (verified / "smoke.py").read_bytes()
    files[ZOL_DIR + "/smoke.py"] = (smoke, 0o644)
    files[ZOL_DIR + "/manifest.json"] = (json.dumps({
        "version": 1, "release_id": ZOL, "smoke_sha256": sha(smoke),
        "files": {k: sha(v) for k, v in zol.items()}}, sort_keys=True).encode(), 0o644)
    # Inert, explicitly synthetic reviewed config. Never load into real Nginx.
    config = {f"etc/nginx/{name}": (f"# H34 synthetic reviewed {name}\n".encode(), 0o644)
              for name in NGINX}
    files.update(config)
    links = {"var/www/maxzolotoy/current": "releases/" + SAY,
             "var/www/zolotoy-dev-production/current": "releases/" + ZOL + "/site"}
    for name in NAMES:
        for part in PARTS:
            links[f"etc/letsencrypt/live/{name}/{part}.pem"] = f"../../archive/{name}/{part}1.pem"
    recovery_set = source / "set"
    recovery_set.mkdir(mode=0o700)
    archive = recovery_set / "recovery.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for name, (body, mode) in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(body), mode
            info.uid = info.gid = ROLE_IDS[role(name)]
            tar.addfile(info, io.BytesIO(body))
        for name, target in sorted(links.items()):
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            info.uid = info.gid = ROLE_IDS[role(name)]
            tar.addfile(info)
    archive.chmod(0o600)
    dump(recovery_set / "manifest.json", {"schema": 1, "bytes": archive.stat().st_size,
                                           "sha256": recovery.digest_file(archive)})
    for name in ("packages.tsv", "systemd-unit-states.txt"):
        put(recovery_set / name, b"synthetic\n")
    manifest, records, _ = drill.verify_four(recovery_set)
    for member, name in records:
        if (member.uid, member.gid) != (ROLE_IDS[role(name)],) * 2:
            raise ValueError("Archived role mismatch")
        if member.isfile() and member.mode != files[name][1]:
            raise ValueError("Archived permissions mismatch")
    report = web.inspect_or_stage(recovery_set, source / "web")
    if {k: v["release_id"] for k, v in report["sites"].items()} != IDS:
        raise ValueError("Release ID drift")
    requested = [p for p in files if p.startswith("etc/letsencrypt/archive/")]
    extras.stage(recovery_set, source / "extras", requested)
    report = json.loads((source / "extras/review.json").read_text())
    expected_paths = set(requested) | {ZOL_DIR + "/manifest.json", ZOL_DIR + "/smoke.py"}
    if (report.get("archive_sha256") != manifest["sha256"]
            or report.get("frontend_release_id") != ZOL or report.get("safe_to_install") is not False
            or report.get("symlinks_created") != 0
            or {row["path"] for row in report["files"]} != expected_paths
            or len(report["files"]) != len(expected_paths)):
        raise ValueError("Supplemental review identity mismatch")
    for row in report["files"]:
        path = row["path"]
        body, mode = files[path]
        owner = ROLE_IDS[role(path)]
        staged = source / "extras/files" / path
        if (row["sha256"] != sha(body) or row["bytes"] != len(body)
                or row["uid"] != owner or row["gid"] != owner or row["mode"] != f"{mode:04o}"
                or staged.read_bytes() != body):
            raise ValueError("Supplemental staged content/role mismatch")
    # Independently reviewed fixture rows: do NOT replace real drift baseline.
    configs = source / "configs"
    configs.mkdir(mode=0o700)
    drift_rows = [{"path": p, "sha256": sha(data), "uid": 0, "gid": 0, "mode": "0644"}
                  for p, (data, _) in config.items()]
    # Verify exact archived content against fixture review, never extract links.
    for row in drift_rows:
        name = row["path"]
        member = dict((n, m) for m, n in records)[name]
        if (member.uid, member.gid, member.mode) != (0, 0, 0o644):
            raise ValueError("Config metadata mismatch")
        with tarfile.open(archive, "r:gz") as tar:
            data = tar.extractfile(member).read()
        if sha(data) != row["sha256"]:
            raise ValueError("Config hash mismatch")
        put(configs / name, data)
    dump(source / "nginx-plan.json", {"schema": 1, "files": [
        {"path": r["path"], "sha256": r["sha256"]} for r in drift_rows]})
    nginx.load_plan(configs, source / "nginx-plan.json")
    return say, zol, manifest["sha256"]
