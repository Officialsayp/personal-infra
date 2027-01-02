
import io, json, os, pathlib, tempfile, tarfile, types, unittest
from dual_origin import DiskState, LiveBackend, sha, VERIFIER_HASH

modules = {}
for key, variable in (("max", "DUAL_MAX_VERIFIER"), ("front", "DUAL_FRONT_VERIFIER")):
    path = pathlib.Path(os.environ[variable])
    raw = path.read_bytes()
    if sha(raw) != VERIFIER_HASH[key]:
        raise RuntimeError("Pinned verifier bytes differ: " + key)
    module = types.ModuleType(key + "_release")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    modules[key] = module

class Local(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = pathlib.Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def test_journal_reopen_and_symlink_refusal(self):
        state = DiskState(self.base)
        self.assertIsNone(state.read())
        state.write({"phase":"PREPARING"})
        self.assertEqual(DiskState(self.base).read(), {"phase":"PREPARING"})
        state.write({"phase":"STAGED"})
        self.assertEqual(DiskState(self.base).read(), {"phase":"STAGED"})
        path = self.base / ".dual-origin-state" / "state.json"
        path.unlink()
        path.symlink_to(self.base / "other")
        with self.assertRaises(OSError):
            state.read()

    def test_pool_add_exact_bytes_and_no_overwrite(self):
        backend = LiveBackend.__new__(LiveBackend)
        backend.pool = self.base / "pool"
        backend.populate_pool({"assets/old-AAAAAAAA.js": b"old"})
        backend.populate_pool({"assets/old-AAAAAAAA.js": b"old", "assets/new-BBBBBBBB.js": b"new"})
        self.assertEqual((backend.pool/"assets/old-AAAAAAAA.js").read_bytes(), b"old")
        self.assertEqual((backend.pool/"assets/new-BBBBBBBB.js").read_bytes(), b"new")
        with self.assertRaisesRegex(RuntimeError, "Historic immutable asset path collision"):
            backend.populate_pool({"assets/old-AAAAAAAA.js": b"mutated"})
        self.assertEqual((backend.pool/"assets/old-AAAAAAAA.js").read_bytes(), b"old")
        with self.assertRaisesRegex(RuntimeError, "Unsupported public asset name"):
            backend.populate_pool({"assets/../escape": b"x"})

    def test_pool_symlink_refusal(self):
        backend = LiveBackend.__new__(LiveBackend)
        backend.pool = self.base / "pool"
        backend.pool.mkdir()
        (backend.pool/"assets").mkdir()
        (backend.pool/"assets"/"evil.js").symlink_to(self.base/"secret")
        with self.assertRaisesRegex(RuntimeError, "Unsafe asset pool entry"):
            backend.populate_pool({"assets/a.js": b"x"})

    def setup_backend(self, site):
        v = modules[site]
        b = LiveBackend.__new__(LiveBackend)
        b.site = site
        b.base = self.base / site
        b.base.mkdir()
        b.releases = b.base / "releases"
        b.releases.mkdir()
        b.verifier = v
        v.ROOT, v.RELEASES = b.base, b.releases
        return b

    def test_real_max_archive_stage_switch_no_network(self):
        b = self.setup_backend("max")
        release = "a"*40
        dist = self.base/"dist"
        dist.mkdir()
        files = {f:b"x" for f in b.verifier.ROOT_FILES}
        for lang in ("ru","en"):
            files[f"{lang}/index.html"] = (f'<html lang="{lang}"><main id="main-{lang}">' +
                f'<link rel="alternate" type="text/markdown" href="https://maxzolotoy.com/{lang}/index.md">' +
                '<script src="/assets/app-AAAAAAAA.js"></script>').encode()
            files[f"{lang}/index.md"] = b"# Example"
        files["assets/app-AAAAAAAA.js"] = b"a"
        files["llms.txt"] = b"https://maxzolotoy.com/ru/index.md https://maxzolotoy.com/en/index.md"
        for name,data in files.items():
            path=dist/name
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(data)
        archive=self.base/"release.tar.gz"
        meta=b.verifier.provenance(release,"1","1")
        b.verifier.package(dist,archive,meta)
        raw=archive.read_bytes()
        txn={"candidate":release, "commit":release, "run":"1", "attempt":"1", "archive_sha":sha(raw)}
        digest=b.stage(txn,raw)
        self.assertEqual(b.stage(txn,raw),digest)
        self.assertFalse((b.base/"current").exists())
        b.switch(release)
        self.assertEqual(b.current(),(release,digest))
        b.protect(release,release)
        self.assertEqual((b.base/"dual-origin-previous").resolve(),b.target(release))

    def test_real_front_archive_stage_switch_no_network(self):
        b = self.setup_backend("front")
        release="b"*40+"-2-1"
        files={name:b"x" for name in b.verifier.MACHINE_FILES}
        for name in ("index.html","ru/index.html","demo/index.html","robots.txt","sitemap.xml","assets/app-AAAAAAAA.js"):
            files[name]=b"x"
        files["release-id.txt"]=(release+"\n").encode()
        smoke=b"synthetic mocked smoke source; not executed"
        manifest=json.dumps({"version":1,"release_id":release,"files":{name:sha(data) for name,data in files.items()},
                             "smoke_sha256":sha(smoke)},sort_keys=True).encode()
        members={"site/"+n:d for n,d in files.items()} | {"manifest.json":manifest,"smoke.py":smoke}
        raw=io.BytesIO()
        with tarfile.open(fileobj=raw,mode="w:gz") as bundle:
            for n,d in members.items():
                member=tarfile.TarInfo(n)
                member.size=len(d)
                bundle.addfile(member,io.BytesIO(d))
        data=raw.getvalue()
        txn={"candidate":release,"archive_sha":sha(data)}
        digest=b.stage(txn,data)
        self.assertFalse((b.base/"current").exists())
        self.assertEqual(b.stage(txn,data),digest)
        b.switch(release)
        self.assertEqual(b.current(),(release,digest))
        b.protect(release,release)
        self.assertEqual((b.base/"dual-origin-candidate").resolve(),b.target(release))

if __name__ == "__main__":
    unittest.main()
