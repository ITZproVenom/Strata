"""Exercise the shipping rewrap implementation; every identity is ephemeral and synthetic."""
import ctypes, hashlib, json, os, plistlib, shlex, subprocess as sp, sys, tempfile
from pathlib import Path
root=Path(__file__).resolve().parents[2]
def run(*args, data=None, ok=True):
    r=sp.run(args, input=data, capture_output=True)
    assert (r.returncode == 0) == ok, (args[0], args[1], r.returncode)
    return r
# Pin only pre-existing unrelated usage-description values; the new device-owner
# explanation must not accidentally overwrite privacy prompts throughout the app.
plist=plistlib.loads((root/"LiveContainer/Info.plist").read_bytes())
guest={k:v for k,v in plist.items() if "UsageDescription" in k and k!="NSFaceIDUsageDescription"}
assert hashlib.sha256(json.dumps(guest,sort_keys=True,ensure_ascii=True).encode()).hexdigest()=="2b3f7821cd2f4d5c3bc4d79eb0ac0c9ffda40e6aecd10e2a97d7bc2f66802811"
assert "signing identity export" in plist["NSFaceIDUsageDescription"]
with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    mode="-dynamiclib" if sys.platform=="darwin" else "-shared"
    library=str(Path(tmp)/"test-export.so")
    run(os.environ.get("CC","cc"),mode,"-fPIC","-Wall","-Wextra","-Werror",
        *shlex.split(os.environ.get("STRATA_OPENSSL_CFLAGS","")),str(root/"ZSign/StrataIdentityExport.c"),
        *shlex.split(os.environ.get("STRATA_OPENSSL_LDFLAGS","")),"-lcrypto","-o",library)
    lib=ctypes.CDLL(library)
    ptr=ctypes.c_void_p; c=ctypes.c_char_p
    f=lib.StrataRewrapIdentity; f.argtypes=[c,ctypes.c_size_t,c,c,ctypes.POINTER(ptr)];f.restype=ctypes.c_int
    lib.CRYPTO_free.argtypes=[ptr,c,ctypes.c_int]
    def rewrap(src, old, new, ok=True):
        out=ptr(); n=f(src,len(src),old,new,ctypes.byref(out))
        assert (n>0)==ok and bool(out)==ok
        if not out: return
        try: return ctypes.string_at(out,n)
        finally: lib.CRYPTO_free(out,None,0)
    # No credentials from this machine are read; keys are owned by this disposable directory.
    def ssl(*args,**kwargs): return run("openssl",*args,**kwargs)
    ssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Test CA",
        "-addext","basicConstraints=critical,CA:TRUE","-keyout","ca.key","-out","ca.pem")
    ssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=Fixture/OU=TESTTEAM","-keyout","leaf.key","-out","leaf.csr")
    ssl("x509","-req","-in","leaf.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-days","1","-out","leaf.pem")
    old="fixture-source"; new="A synthetic 界 passphrase"
    def make(password,*extra):
        return ssl("pkcs12","-export","-in","leaf.pem","-inkey","leaf.key","-certfile","ca.pem",
                   "-passout","pass:"+password,*extra).stdout
    src=make(old); original=hashlib.sha256(src).digest()
    out=rewrap(src,old.encode(),new.encode()); assert out!=src and hashlib.sha256(src).digest()==original
    encryption=ssl("pkcs12","-info","-noout","-passin","pass:"+new,data=out).stderr.decode().lower()
    assert encryption.count("aes-256-cbc")==2 and "mac: sha256" in encryption and "150000" in encryption
    ssl("pkcs12","-noout","-passin","pass:"+old,data=out,ok=False)
    ssl("pkcs12","-noout","-passin","pass:",data=out,ok=False)
    assert ssl("x509","-outform","DER",data=ssl("pkcs12","-clcerts","-nokeys","-passin","pass:"+new,data=out).stdout).stdout == ssl("x509","-in","leaf.pem","-outform","DER").stdout
    assert ssl("x509","-outform","DER",data=ssl("pkcs12","-cacerts","-nokeys","-passin","pass:"+new,data=out).stdout).stdout == ssl("x509","-in","ca.pem","-outform","DER").stdout
    # Demonstrate the exported key actually signs a challenge verifiable with the ORIGINAL leaf.
    Path("message").write_bytes(os.urandom(40))
    private=ssl("pkcs12","-nocerts","-nodes","-passin","pass:"+new,data=out).stdout
    signature=ssl("dgst","-sha256","-sign","/dev/stdin","message",data=private).stdout
    del private
    Path("proof.sig").write_bytes(signature)
    public=ssl("x509","-in","leaf.pem","-pubkey","-noout").stdout
    ssl("dgst","-sha256","-verify","/dev/stdin","-signature","proof.sig","message",data=public)
    # Wrong or unusable sources fail closed, with no output allocated.
    for bad in (b"",src[:-1],src+b"x",make(old,"-nomac"),
                ssl("pkcs12","-export","-nokeys","-in","leaf.pem","-passout","pass:"+old).stdout):
        rewrap(bad,old.encode(),new.encode(),False)
    rewrap(src,b"incorrect",new.encode(),False)
    for bad in (b"",b"short",b"x"*1025): rewrap(src,old.encode(),bad,False)
    rewrap(make(""),b"",new.encode())
    rewrap(make(old,"-keypbe","PBE-SHA1-3DES","-certpbe","PBE-SHA1-3DES","-macalg","sha1"),old.encode(),new.encode())
    # Corrupt the MAC digest, not the DER envelope.
    marker=bytes.fromhex("060960864801650304020105000420")
    assert src.count(marker)==1
    pos=src.index(marker)+len(marker); corrupt=bytearray(src); corrupt[pos]^=1
    rewrap(bytes(corrupt),old.encode(),new.encode(),False)

    # Exercise failure and success in separate fresh processes without warming default providers.
    run(os.environ.get("CC","cc"),"-Wall","-Wextra","-Werror",
        *shlex.split(os.environ.get("STRATA_OPENSSL_CFLAGS","")),str(root/"Tests/certificate-export/provider-probe.c"),
        str(root/"ZSign/StrataIdentityExport.c"),*shlex.split(os.environ.get("STRATA_OPENSSL_LDFLAGS","")),"-lcrypto","-o","probe")
    Path("source.p12").write_bytes(src);Path("invalid.bin").write_bytes(b"!")
    run("./probe","source.p12","1");run("./probe","invalid.bin","0")
    # Separate successful exports use independent encryption salts.
    assert out!=rewrap(src,old.encode(),new.encode())
    if sys.platform=="darwin":
        # Data protection Keychain must not be mutated: memory-only Apple import on macOS 15+.
        Path("fixture.p12").write_bytes(out)
        run("xcrun","swift",str(root/"Tests/certificate-export/apple-import.swift"),"fixture.p12",new)
print("PASS: production PKCS#12 round trip, chain, sign/verify, protection, malformed/negative cases")
