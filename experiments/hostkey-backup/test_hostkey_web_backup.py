
from hostkey_web_backup import *
from pathlib import Path
import hashlib,io,tarfile,json,unittest,os
REFERENCES={name:(Path(__file__).resolve().parents[1]/'geodns'/'ru-fallback'/name).read_bytes() for name in RU_REF_SHA}
class Tests(unittest.TestCase):
 def setUp(self):
  self.links=["releases/"+"a"*40,"releases/"+"b"*40+"-12-1/site"]
  self.files={"maxzolotoy/index.html":(b"hello",0o644),"zolotoy-dev-production/index.html":(b"world",0o644),**{"nginx/"+n:(b"test",0o644) for n in CONF},**{"selectel-reference/"+n:(b,0o644) for n,b in REFERENCES.items()}}
 def test_roundtrip(self):
  a=capsule(self.files,self.links)
  self.assertEqual(verify_capsule(a),(9,digest(a)))
  self.assertEqual(a,capsule(self.files,self.links))
 def test_links(self):
  for wrong in ("../abc","/etc/passwd","releases/ABC","releases/"+ "f"*40+"/site"):
   with self.assertRaises(ValueError): validate_link(0,wrong)
 def test_unsafe_path(self):
  for wrong in ("../x","a//b","/a","a/../b","./x","a\\b","a b"):
   with self.assertRaises(ValueError): safe_rel(wrong)
 def test_wrong_mode(self):
  with self.assertRaises(ValueError): add_file({}, "foo",b"a",0o666)
 def test_repo_pin(self):
  self.assertTrue(validate_repo("s3:https://s3.ru-1.storage.selcloud.ru/hostkey-web-private", "a"*64))
  for bad in ("s3:https://example.com/a","s3:https://s3.ru-1.storage.selcloud.ru/old/bucket","file:///tmp/x","s3:https://s3.ru-1.storage.selcloud.ru/other-bucket"):
   with self.assertRaises(ValueError): validate_repo(bad,"a"*64)
 def test_snapshot_id(self):
  data=json.dumps({"message_type":"summary","snapshot_id":"a"*64}).encode()
  self.assertEqual(snapshot_id(data),"a"*64)
  for bad in (b"{}",data+b"\n"+data,b'{"message_type":"summary","snapshot_id":"123"}',data+b'\n{}'):
   with self.assertRaises((ValueError,TypeError)): snapshot_id(bad)
 def test_wrong_scope(self):
  files={**self.files,"etc/shadow":(b"secret",0o600)}
  with self.assertRaises(ValueError): capsule(files,self.links)
 def test_tampering(self):
  data=capsule(self.files,self.links)
  with self.assertRaises(Exception): verify_capsule(data[:-5])
 def test_manifest(self):
  data=capsule(self.files,self.links)
  with tarfile.open(fileobj=io.BytesIO(data),mode="r:gz") as t:
   m=json.load(t.extractfile("manifest.json"))
   self.assertEqual(m["files"]["maxzolotoy/index.html"]["sha256"],hashlib.sha256(b"hello").hexdigest())
 def test_reference_pin(self):
  for name,b in REFERENCES.items(): self.assertEqual(digest(b), RU_REF_SHA[name])
  bad={**self.files,"selectel-reference/georouting-ru-fallback.conf":(b"changed",0o644)}
  with self.assertRaises(ValueError): capsule(bad,self.links)
 def test_bounded_input_output(self):
  argv=[sys.executable,"-B","-c","import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"]
  self.assertEqual(run_bounded(argv,{},b'x'*131073,timeout=2,out_limit=131073),b'x'*131073)
 def test_bounded_limit(self):
  argv=[sys.executable,"-B","-c","import sys; sys.stdout.write('x'*20000)"]
  with self.assertRaises(ValueError): run_bounded(argv,{},timeout=2,out_limit=100)
 def test_bounded_timeout(self):
  argv=[sys.executable,"-B","-c","import time; time.sleep(2)"]
  with self.assertRaises((ValueError,subprocess.TimeoutExpired)): run_bounded(argv,{},timeout=0.1)
 def test_bounded_nonzero(self):
  argv=[sys.executable,"-B","-c","import sys; sys.exit(3)"]
  with self.assertRaises(ValueError): run_bounded(argv,{},timeout=2)


 def test_concatenated_gzip(self):
  data=capsule(self.files,self.links)
  with self.assertRaises(ValueError): verify_capsule(data+data)
 def test_tampered_manifest(self):
  data=capsule(self.files,self.links)
  original=tarfile.open(fileobj=io.BytesIO(data),mode="r:gz")
  raw=io.BytesIO()
  with tarfile.open(fileobj=raw,mode="w",format=tarfile.USTAR_FORMAT) as tar:
   for item in original:
    b=original.extractfile(item).read()
    if item.name=="maxzolotoy/index.html": b=b"HELLO"
    tar.addfile(item,io.BytesIO(b))
  with self.assertRaises(ValueError): verify_capsule(gzip.compress(raw.getvalue(),mtime=0))
 def test_arbitrary_tar_member(self):
  raw=io.BytesIO()
  with tarfile.open(fileobj=raw,mode="w",format=tarfile.USTAR_FORMAT) as tar:
   h=tarfile.TarInfo("../bad"); h.type=tarfile.SYMTYPE; h.linkname="/etc/passwd"; tar.addfile(h)
  with self.assertRaises(ValueError): verify_capsule(gzip.compress(raw.getvalue(),mtime=0))


 def test_export_refuses_wrong_live_baseline(self):
  from unittest.mock import patch
  with patch("hostkey_web_backup.capture_locks",return_value=contextlib.nullcontext()),patch("hostkey_web_backup.capture",return_value=(self.files,self.links)):
   with self.assertRaises(ValueError): oneoff_export(REFERENCES)
unittest.main(argv=["test"],verbosity=2)
