import hashlib,hmac,io,os,re,subprocess,tarfile,tempfile
from pathlib import Path
key=os.environ.get("SITE_ARCHIVE_KEY", "")
assert re.fullmatch(r"[0-9a-f]{64}",key), "SITE_ARCHIVE_KEY missing or invalid"
raw=bytes.fromhex(key)
pw=hmac.digest(raw,b"enc-v1","sha256").hex().encode()+b"\n"
mac=hmac.digest(raw,b"mac-v1","sha256")
b=Path("encrypted/vionode-mirror.enc").read_bytes()
magic=b"VIONODE1\n"
assert b.startswith(magic) and len(b)<=17*1024*1024
b=b[len(magic):]; tag,b=b[:32],b[32:]
assert hmac.compare_digest(tag,hmac.digest(mac,b,"sha256")), "Invalid archive MAC"
with tempfile.TemporaryDirectory() as d:
    p=Path(d)/"cipher"; p.write_bytes(b)
    data=subprocess.run(["openssl","enc","-d","-aes-256-cbc","-pbkdf2","-iter","200000","-md","sha256","-pass","stdin","-in",str(p)],input=pw,capture_output=True,check=True).stdout
assert len(data)<=16*1024*1024
with tarfile.open(fileobj=io.BytesIO(data),mode="r:") as t:
    seen=set()
    for m in t:
        assert m.isfile() and re.fullmatch(r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)+",m.name)
        assert m.name not in seen and m.size<=1024*1024
        seen.add(m.name)
        p=Path("_site")/m.name
        p.parent.mkdir(parents=True,exist_ok=True)
        with p.open("xb") as f: f.write(t.extractfile(m).read())
print("Mirror archive restored:",len(seen),"files")
