#!/usr/bin/env python3
"""builds host-test fixtures: signed lists (good/tampered/expired/...), v1+v2+v3 apks, with independent cert fingerprints"""
import base64, hashlib, io, json, os, struct, subprocess, sys, time, zipfile, datetime
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import ac_tool as t
FIX = os.path.join(ROOT, "tests", "fix")
os.makedirs(FIX, exist_ok=True)

def run(*a):
    r = subprocess.run(a, capture_output=True, text=True)
    if r.returncode: raise SystemExit("cmd failed: %s\n%s%s" % (a, r.stdout, r.stderr))
    return r.stdout + r.stderr

def sign_list(kind, src, out, ver=None, days=30):
    json.dump(src, open(out + ".src", "w"))
    args = ["python3", os.path.join(ROOT, "tools", "ac_tool.py"), "sign", kind, out + ".src", out, "--days", str(days)]
    if ver is not None: args += ["--ver", str(ver)]
    run(*args); os.remove(out + ".src")

apps = {"warn": ["com.topjohnwu.magisk", "me.weishu.kernelsu"], "block": ["catch_.me_.if_.you_.can_", "com.evil.cheat*"], "white": ["com.topjohnwu.magisk.stub"]}
libs = {"warn": ["libwarnme"], "block": ["libcheatx", "frida"], "white": ["libwhitelisted"]}
sign_list("apps", apps, FIX + "/apps_ok.json", ver=5)
sign_list("libs", libs, FIX + "/libs_ok.json", ver=5)
sign_list("apps", apps, FIX + "/apps_old.json", ver=2)
sign_list("apps", apps, FIX + "/apps_expired.json", ver=9, days=-1)
env = json.load(open(FIX + "/apps_ok.json"))
pl = base64.b64decode(env["payload"]).replace(b"com.topjohnwu.magisk", b"com.topjohnwu.magiskX")  # content edit, same sig
json.dump({"payload": base64.b64encode(pl).decode(), "sig": env["sig"]}, open(FIX + "/apps_tampered.json", "w"))
# empty block list "attack": attacker rewrites payload and signs with his own key
fake = {"t": "apps", "ver": 99, "ts": int(time.time()), "exp": int(time.time()) + 99999, "warn": [], "block": [], "white": []}
fb = json.dumps(fake, sort_keys=True, separators=(",", ":")).encode()
other = os.urandom(32)
json.dump({"payload": base64.b64encode(fb).decode(), "sig": base64.b64encode(t.sign(other, fb)).decode()}, open(FIX + "/apps_forged.json", "w"))

# ---- apks
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, u"acdemo test")])
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2020, 1, 1)).not_valid_after(datetime.datetime(2060, 1, 1)).sign(key, hashes.SHA256()))
der = cert.public_bytes(serialization.Encoding.DER)
want = hashlib.sha256(der).hexdigest()

def base_zip():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", b"manifest" * 50)
        z.writestr("classes.dex", os.urandom(4000))
    return b.getvalue()

def with_block(zdata, pairs):
    eocd = zdata.rfind(b"PK\x05\x06")
    cd_off = struct.unpack_from("<I", zdata, eocd + 16)[0]
    body = b"".join(struct.pack("<QI", len(v) + 4, i) + v for i, v in pairs)
    size = len(body) + 24
    block = struct.pack("<Q", size) + body + struct.pack("<Q", size) + b"APK Sig Block 42"
    out = bytearray(zdata[:cd_off] + block + zdata[cd_off:])
    new_eocd = eocd + len(block)
    struct.pack_into("<I", out, new_eocd + 16, cd_off + len(block))
    return bytes(out)

def signer(v3):
    certs = struct.pack("<I", len(der)) + der
    sd = struct.pack("<I", 8) + b"\0" * 8                       # digests
    sd += struct.pack("<I", len(certs)) + certs
    if v3: sd += struct.pack("<II", 24, 0x7fffffff)             # min/max sdk
    sd += struct.pack("<I", 0)                                  # attributes
    sig = struct.pack("<I", 4) + b"sigs"
    pub = b"pubkey"
    signer = struct.pack("<I", len(sd)) + sd + struct.pack("<I", len(sig)) + sig + struct.pack("<I", len(pub)) + pub
    return struct.pack("<I", len(signer) + 4) + struct.pack("<I", len(signer)) + signer  # signers seq: [len][signer len][signer]

z = base_zip()
open(FIX + "/unsigned.apk", "wb").write(z)
open(FIX + "/v2.apk", "wb").write(with_block(z, [(0x7109871a, signer(False))]))
open(FIX + "/v3.apk", "wb").write(with_block(z, [(0x42726577, b"junk"), (0xf05368c0, signer(True))]))
# v1 (jar) via real keytool/jarsigner
ks = FIX + "/ks.jks"
if os.path.exists(ks): os.remove(ks)
run("keytool", "-genkeypair", "-alias", "acdemo", "-keyalg", "RSA", "-keysize", "2048", "-validity", "9000", "-keystore", ks,
    "-storepass", "testpass", "-keypass", "testpass", "-dname", "CN=acdemo v1")
open(FIX + "/v1.apk", "wb").write(z)
run("jarsigner", "-keystore", ks, "-storepass", "testpass", FIX + "/v1.apk", "acdemo")
out = run("keytool", "-printcert", "-jarfile", FIX + "/v1.apk")
v1fp = [l.split("SHA256:")[1].strip().replace(":", "").lower() for l in out.splitlines() if "SHA256:" in l][0]
os.remove(ks)

json.dump({"v2": want, "v3": want, "v1": v1fp}, open(FIX + "/certs.json", "w"))
assert t.apk_cert_sha256(FIX + "/v2.apk") == want
assert t.apk_cert_sha256(FIX + "/v3.apk") == want
assert t.apk_cert_sha256(FIX + "/v1.apk") == v1fp, (t.apk_cert_sha256(FIX + "/v1.apk"), v1fp)
print("fixtures ok; python parser matches independent fingerprints (cryptography / keytool)")
