#!/usr/bin/env python3
"""Download exact DB-IP Lite database to a new file, verify before publication."""
import argparse
import gzip
import hashlib
import json
import os
import tempfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    dest = args.destination
    lock = json.loads((HERE / "sources.lock.json").read_text())["database"]
    if dest.exists() or dest.is_symlink() or not dest.parent.is_dir():
        raise SystemExit("use a new path in an existing trusted directory")
    request = urllib.request.Request(lock["url"], headers={"User-Agent":"personal-infra-geodns/1"})
    with urllib.request.urlopen(request, timeout=30) as response:
        if response.geturl() != lock["url"]:
            raise ValueError("unexpected redirect")
        compressed = response.read(8 * 1024 * 1024 + 1)
    if len(compressed) > 8 * 1024 * 1024:
        raise ValueError("compressed size limit")
    import io
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as gz:
        data = gz.read(lock["uncompressed_bytes"] + 1)
    if len(data) != lock["uncompressed_bytes"] or hashlib.sha256(data).hexdigest() != lock["uncompressed_sha256"] or hashlib.sha1(data).hexdigest() != lock["publisher_uncompressed_sha1"]:
        raise ValueError("DB-IP snapshot integrity check failed")
    fd, temp = tempfile.mkstemp(prefix=".geo-db-", dir=dest.parent)
    try:
        with os.fdopen(fd,"wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.link(temp,dest)
        dirfd = os.open(dest.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        os.unlink(temp)
    print("verified DB-IP snapshot", lock["uncompressed_sha256"])

if __name__ == "__main__":
    main()
