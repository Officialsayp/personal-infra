#!/usr/bin/env python3
"""Candidate: capture public HOSTKEY releases and reviewed Nginx files only.
No install mode, no secret export, no plaintext on disk, no remote deletion.
Run on the actual host only after a dedicated repo and credentials are approved."""
import contextlib, fcntl, gzip, hashlib, io, json, os, re, selectors, signal, stat, subprocess, sys, tarfile, time, zlib
from pathlib import PurePosixPath

BASE = ("/var/www/maxzolotoy", "/var/www/zolotoy-dev-production")
LOCKS = tuple(b + "/releases/" + n for b,n in zip(BASE, (".deploy-maxzolotoy.lock",".deploy-production.lock")))
CONF = ("nginx.conf","default-reject.conf","zolotoy-routes.conf","zolotoy-routes.js")
# Reviewed Selectel fallback snapshots at personal-infra PR #50, not UK live config.
RU_REF_SHA = {
    "georouting-ru-fallback.conf":"775a38456dfd2bce93e01f6191aaf5d069c5ca678bad798141b2afc9f9013334",
    "zolotoy-ru-fallback-routes.conf":"48c7b06ac9d1783b14de1608758a4bdea68c62f9a809e1539128a49ae0186bf7",
    "zolotoy-ru-fallback-routes.js":"abb3f8bacecc3395d0a19f3334d2883d51d11e8fc86bd98b0e38d5231b1f3d67",
}
RU_REF_DIR="/usr/local/share/hostkey-site-recovery/ru-fallback"
# One-off export to the owner's Library is restricted to this reviewed live baseline.
EXPORT_CONFIG_SHA={
    "nginx.conf":"0641fc8016d5cce900235b2113ec8c8d1272fb4480fc1218ecddebc870643754",
    "default-reject.conf":"a9461cce031ea8123ff58433ca5036dd50db8c04d3fe51319491b114efc40b52",
    "zolotoy-routes.conf":"5521ac283c57faad5b398f9ba6d44308be191c3d890df1992b32011c0ce81b91",
    "zolotoy-routes.js":"e0fcdb6188d0606d41ed4baa1949601ab7fb0329f2532c51c45d7175c763c75e",
}
EXPORT_LINKS=[
    "releases/50dd546026be072cd76e5234576df3a290007d57",
    "releases/91b99a769221ac3f57fdd15f3a58e47d3f849293-51239890474-1/site",
]
RX = (r"releases/[0-9a-f]{40}",r"releases/[0-9a-f]{40}-[0-9]+-[0-9]+/site")
NAME = "hostkey-web-capsule.tar.gz"
TAG = "hostkey-web-v1"
LIMIT = 32 * 1024**2
MAX_FILES = 1024
MAX_ONE = 8 * 1024**2
DIR = os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
FILE = os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK

def require(cond):
    if not cond:
        raise ValueError("capture contract rejected")

def digest(data):
    return hashlib.sha256(data).hexdigest()

def safe_rel(s):
    require(type(s) is str and len(s)<=512 and re.fullmatch(r"[A-Za-z0-9._/-]+",s) is not None)
    require(not s.startswith("/") and all(c not in ("",".","..") for c in s.split("/")))
    return s

def validate_link(index, link):
    require(re.fullmatch(RX[index],link) is not None)
    return link

@contextlib.contextmanager
def directory(path):
    require(path.startswith("/"))
    fd=os.open("/",DIR)
    try:
        for part in safe_rel(path[1:]).split("/"):
            nxt=os.open(part,DIR,dir_fd=fd)
            os.close(fd); fd=nxt
        yield fd
    finally:
        os.close(fd)

def regular(fd):
    s=os.fstat(fd)
    require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and not (s.st_mode&0o022))
    return s

def read_one(fd,name,expected_uid=None):
    safe_rel(name); require("/" not in name)
    f=os.open(name,FILE,dir_fd=fd)
    try:
        s=regular(f); require(0<=s.st_size<=MAX_ONE and (expected_uid is None or s.st_uid==expected_uid))
        parts=[]; remaining=s.st_size+1
        while remaining:
            b=os.read(f,min(65536,remaining))
            if not b: break
            parts.append(b); remaining-=len(b)
        data=b"".join(parts)
        e=regular(f)
        require(len(data)==s.st_size and (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_uid,s.st_gid,s.st_mode)==(e.st_dev,e.st_ino,e.st_size,e.st_mtime_ns,e.st_ctime_ns,e.st_uid,e.st_gid,e.st_mode))
        return data,stat.S_IMODE(s.st_mode)
    finally:
        os.close(f)

def add_file(files,name,data,mode):
    safe_rel(name)
    require(name not in files and len(files)<MAX_FILES and len(data)<=MAX_ONE)
    require(sum(len(x[0]) for x in files.values()) + len(data)<=LIMIT)
    require(mode in (0o444,0o440,0o400,0o644,0o640,0o600,0o755,0o750,0o700,0o555,0o550,0o500))
    files[name]=(data,mode)

def read_tree(fd,prefix,files,depth=0):
    require(depth<=16)
    ds=os.fstat(fd)
    require(stat.S_ISDIR(ds.st_mode) and not ds.st_mode&0o022)
    for name in sorted(os.listdir(fd)):
        safe_rel(name); require("/" not in name)
        file=prefix+"/"+name
        s=os.stat(name,dir_fd=fd,follow_symlinks=False)
        if stat.S_ISDIR(s.st_mode):
            d=os.open(name,DIR,dir_fd=fd)
            try:
                require((s.st_dev,s.st_ino)==(os.fstat(d).st_dev,os.fstat(d).st_ino))
                read_tree(d,file,files,depth+1)
            finally: os.close(d)
        else:
            require(stat.S_ISREG(s.st_mode))
            data,mode=read_one(fd,name)
            add_file(files,file,data,mode)

def current_links():
    out=[]
    for i,base in enumerate(BASE):
        with directory(base) as fd:
            out.append(validate_link(i,os.readlink("current",dir_fd=fd)))
    return out

@contextlib.contextmanager
def capture_locks():
    with contextlib.ExitStack() as stack:
        for path in LOCKS:
            p=PurePosixPath(path)
            d=stack.enter_context(directory(str(p.parent)))
            f=os.open(p.name,FILE,dir_fd=d)
            stack.callback(os.close,f)
            s=regular(f); require(stat.S_IMODE(s.st_mode)==0o600 and s.st_size==0)
            fcntl.flock(f,fcntl.LOCK_SH|fcntl.LOCK_NB)
            again=os.stat(p.name,dir_fd=d,follow_symlinks=False)
            require((s.st_dev,s.st_ino)==(again.st_dev,again.st_ino))
        yield

def read_reference():
    with directory(RU_REF_DIR) as fd:
        return {name:read_one(fd,name,expected_uid=0)[0] for name in RU_REF_SHA}

def capture(references):
    require(set(references)==set(RU_REF_SHA))
    files={}
    links=current_links()
    for i,(base,link) in enumerate(zip(BASE,links)):
        prefix=("maxzolotoy","zolotoy-dev-production")[i]
        with directory(base+"/"+link) as d:
            before=len(files)
            read_tree(d,prefix,files)
            require(len(files)>before)
    with directory("/etc/nginx") as fd:
        for name in CONF:
            data,mode=read_one(fd,name,expected_uid=0)
            add_file(files,"nginx/"+name,data,mode)
    for name,data in references.items():
        require(digest(data)==RU_REF_SHA[name])
        add_file(files,"selectel-reference/"+name,data,0o644)
    require(current_links()==links)
    return files,links

def oneoff_export(references):
    """Call from reviewed source only; exact baseline, no local file writes or Restic."""
    import base64
    with capture_locks():
        files,links=capture(references)
        require(links==EXPORT_LINKS)
        require(all(digest(files["nginx/"+n][0])==v for n,v in EXPORT_CONFIG_SHA.items()))
        # Match the previously accepted 141 public regular website files.
        require(sum(p.startswith(("maxzolotoy/","zolotoy-dev-production/")) for p in files)==141)
        data=capsule(files,links)
        count,sha=verify_capsule(data)
    encoded=base64.b64encode(data).decode("ascii")
    require(len(encoded)<=3_500_000)
    return {"schema":TAG,"sha256":sha,"bytes":len(data),"files":count,"base64":encoded}

def json_bytes(x):
    return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(",",":")).encode()

def manifest_for(files,links):
    require(len(links)==2)
    for i,l in enumerate(links): validate_link(i,l)
    m={"schema":"hostkey-web-v1","links":dict(zip(("maxzolotoy","zolotoy-dev-production"),links)),
       "files":{p:{"bytes":len(b),"sha256":digest(b),"mode":mode} for p,(b,mode) in sorted(files.items())}}
    require(set(p.split("/")[0] for p in files)=={"maxzolotoy","zolotoy-dev-production","nginx","selectel-reference"})
    require(set(p for p in files if p.startswith("nginx/"))=={"nginx/"+n for n in CONF})
    require(set(p for p in files if p.startswith("selectel-reference/"))=={"selectel-reference/"+n for n in RU_REF_SHA})
    require(all(digest(files["selectel-reference/"+n][0])==v for n,v in RU_REF_SHA.items()))
    return m

def capsule(files,links):
    m=manifest_for(files,links)
    raw=io.BytesIO()
    with gzip.GzipFile(fileobj=raw,mode="wb",mtime=0) as z:
        with tarfile.open(fileobj=z,mode="w|",format=tarfile.USTAR_FORMAT) as t:
            for p,(data,mode) in sorted({**files,"manifest.json":(json_bytes(m),0o600)}.items()):
                safe_rel(p)
                h=tarfile.TarInfo(p); h.size=len(data); h.mode=mode; h.mtime=0
                t.addfile(h,io.BytesIO(data))
    data=raw.getvalue()
    require(len(data)<=LIMIT)
    return data

def verify_capsule(data):
    require(len(data)<=LIMIT)
    files={}; end=0
    dec=zlib.decompressobj(wbits=31)
    expanded=dec.decompress(data,LIMIT+2*1024**2+1)
    require(dec.eof and not dec.unconsumed_tail and not dec.unused_data and len(expanded)<=LIMIT+2*1024**2)
    with tarfile.open(fileobj=io.BytesIO(expanded),mode="r:") as t:
        for h in t:
            require(h.isfile() and h.pax_headers=={} and h.size<=MAX_ONE and h.uid==0 and h.gid==0)
            f=t.extractfile(h); require(f is not None)
            b=f.read(h.size+1)
            require(len(b)==h.size)
            add_file(files,h.name,b,h.mode)
            end=max(end,h.offset_data+((h.size+511)//512)*512)
    require(end>0 and len(expanded)%512==0 and len(expanded)-end>=1024 and all(b==0 for b in expanded[end:]))
    manifest=files.pop("manifest.json")
    m=json.loads(manifest[0])
    require(type(m) is dict and m.keys()=={"schema","links","files"} and m["schema"]=="hostkey-web-v1")
    require(manifest[1]==0o600)
    require(m["links"].keys()=={"maxzolotoy","zolotoy-dev-production"})
    links=[m["links"][k] for k in ("maxzolotoy","zolotoy-dev-production")]
    require(manifest[0]==json_bytes(manifest_for(files,links)))
    return len(files),digest(data)

def validate_repo(repo,expected):
    require(re.fullmatch(r"s3:https://s3\.ru-1\.storage\.selcloud\.ru/hostkey-web-[a-z0-9][a-z0-9-]{0,49}[a-z0-9]",repo) is not None)
    require(re.fullmatch(r"[a-f0-9]{64}",expected) is not None)
    return repo

def snapshot_id(data):
    lines=[json.loads(line) for line in data.splitlines()]
    result=[x for x in lines if x.get("message_type")=="summary"]
    require(len(result)==1 and result[0] is lines[-1] and not result[0].get("dry_run",False))
    sid=result[0].get("snapshot_id","")
    require(re.fullmatch(r"[0-9a-f]{64}",sid) is not None)
    return sid

def secret_file(path,max_bytes=8192):
    # systemd credentials may be read-only mode 0400. Never print contents.
    fd=os.open(path,FILE)
    try:
        s=regular(fd)
        require(s.st_uid==0 and not s.st_mode&0o077 and s.st_size<=max_bytes)
        data=os.read(fd,max_bytes+1)
        require(0<len(data)<=max_bytes and len(data)==s.st_size)
        val=data.rstrip(b"\n").decode("utf-8")
        require(val and "\n" not in val and "\r" not in val and "\x00" not in val)
        return val
    finally: os.close(fd)

def run_bounded(argv,env,stdin=None,timeout=300,out_limit=LIMIT):
    require(stdin is None or len(stdin)<=LIMIT)
    p=subprocess.Popen(argv,stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                       stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,start_new_session=True)
    buffers={"out":bytearray(),"err":bytearray()}; pos=0
    end=time.monotonic()+timeout
    try:
        with selectors.DefaultSelector() as sel:
            for stream,k in ((p.stdout,"out"),(p.stderr,"err")):
                os.set_blocking(stream.fileno(),False)
                sel.register(stream,selectors.EVENT_READ,k)
            if p.stdin is not None:
                os.set_blocking(p.stdin.fileno(),False)
                sel.register(p.stdin,selectors.EVENT_WRITE,"in")
            while sel.get_map():
                remaining=end-time.monotonic(); require(remaining>0)
                for key,_ in sel.select(remaining):
                    k=key.data; stream=key.fileobj
                    if k=="in":
                        try:
                            if pos<len(stdin): pos+=os.write(stream.fileno(),stdin[pos:pos+65536])
                        except BlockingIOError: continue
                        except BrokenPipeError: raise ValueError("input not consumed")
                        if pos==len(stdin): sel.unregister(stream); stream.close()
                    else:
                        try: data=os.read(stream.fileno(),65536)
                        except BlockingIOError: continue
                        if not data:
                            sel.unregister(stream); stream.close(); continue
                        buffers[k]+=data
                        require(len(buffers[k])<=(out_limit if k=="out" else 1024**2))
            require(p.wait(timeout=max(0.01,end-time.monotonic()))==0)
            require(stdin is None or pos==len(stdin))
            return bytes(buffers["out"])
    finally:
        if p.poll() is None:
            with contextlib.suppress(ProcessLookupError): os.killpg(p.pid,signal.SIGKILL)
        p.wait()
        for stream in (p.stdin,p.stdout,p.stderr):
            if stream is not None: stream.close()

def run_restic(env,args,stdin=None,timeout=300,out_limit=LIMIT):
    return run_bounded(["/usr/bin/restic","--no-cache","--retry-lock","30s",*args],env,stdin,timeout,out_limit)

def main(mode):
    require(os.geteuid()==0)
    if mode=="capture-only":
        with capture_locks():
            files,links=capture(read_reference())
            data=capsule(files,links); verify_capsule(data)
        print("PASS capture-only in memory (no Restic); files="+str(len(files)))
        return
    root="/etc/hostkey-site-recovery"
    cred=os.environ["CREDENTIALS_DIRECTORY"]
    # Credentials are provisioned by owner, not inferred from old Selectel files.
    repo=secret_file(root+"/repository")
    expected=secret_file(root+"/repository-id")
    validate_repo(repo,expected)
    env={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","RESTIC_REPOSITORY":repo,
         "RESTIC_PASSWORD_FILE":cred+"/restic-password",
         "AWS_ACCESS_KEY_ID":secret_file(cred+"/s3-key-id"),
         "AWS_SECRET_ACCESS_KEY":secret_file(cred+"/s3-secret-key")}
    # Validate owner/mode without reading password bytes; restic reads the credential.
    fd=os.open(env["RESTIC_PASSWORD_FILE"],FILE)
    try:
        st=regular(fd); require(st.st_uid==0 and not st.st_mode&0o077 and 0<st.st_size<=8192)
    finally: os.close(fd)
    c=json.loads(run_restic(env,["cat","config"],out_limit=32768))
    require(c.get("id")==expected)
    if mode=="check":
        run_restic(env,["check","--read-data"],timeout=900)
        print("PASS hostkey-web-v1 full repository check")
        return
    refs=read_reference()
    # Hold both deploy locks only for capture; network upload cannot block deploy.
    with capture_locks():
        files,links=capture(refs); data=capsule(files,links); verify_capsule(data)
    sid=snapshot_id(run_restic(env,["backup","--json","--host","maxzolotoy-uk","--tag",TAG,"--stdin","--stdin-filename",NAME],stdin=data))
    retrieved=run_restic(env,["dump",sid,"/"+NAME])
    require(retrieved==data and verify_capsule(retrieved)==verify_capsule(data))
    print("PASS hostkey-web-v1 snapshot read back from remote repository; files="+str(len(files)))
if __name__=="__main__":
    try:
        require(len(sys.argv)==2 and sys.argv[1] in ("backup","check","capture-only"))
        main(sys.argv[1])
    except Exception:
        print("FAIL hostkey-web-v1; inspect secure operator channel",file=sys.stderr)
        sys.exit(1)
