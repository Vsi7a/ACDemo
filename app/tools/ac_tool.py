#!/usr/bin/env python3
"""ac_tool.py - key management + list signing for the acdemo anti-cheat. pure python 3, no dependencies (works in Termux).

  keygen [--force]                      new ed25519 key, writes keys/ac_ed25519.seed and jni/ac/ac_keys.h
  sign apps|libs SRC.json OUT.json      sign a list (--ver N, --days D)  -> upload OUT.json to github
  show ENVELOPE.json                    decode + verify an envelope against the current public key
  cert APK                              print signer certificate sha256 of an apk (v3/v2/v1)
  setcert HEX                           write the expected apk cert into jni/ac/ac_keys.h
"""
import argparse, base64, hashlib, io, json, os, re, secrets, struct, sys, time, zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEED = os.path.join(ROOT, "keys", "ac_ed25519.seed")
KEYS_H = os.path.join(ROOT, "jni", "ac", "ac_keys.h")

# ------------------------------------------------------------------ ed25519 (RFC 8032 reference)
p = 2**255 - 19
q = 2**252 + 27742317777372353535851937790883648493


def sha512(s):
    return hashlib.sha512(s).digest()


def inv(x):
    return pow(x, p - 2, p)


d = -121665 * inv(121666) % p
sqrt_m1 = pow(2, (p - 1) // 4, p)


def recover_x(y, sign):
    if y >= p:
        return None
    x2 = (y * y - 1) * inv(d * y * y + 1) % p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * sqrt_m1 % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


g_y = 4 * inv(5) % p
g_x = recover_x(g_y, 0)
G = (g_x, g_y, 1, g_x * g_y % p)


def point_add(P, Q):
    A, B = (P[1] - P[0]) * (Q[1] - Q[0]) % p, (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C, D = 2 * P[3] * Q[3] * d % p, 2 * P[2] * Q[2] % p
    E, F, G_, H = B - A, D - C, D + C, B + A
    return (E * F % p, G_ * H % p, F * G_ % p, E * H % p)


def point_mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = point_add(Q, P)
        P = point_add(P, P)
        s >>= 1
    return Q


def compress(P):
    zinv = inv(P[2])
    x = P[0] * zinv % p
    y = P[1] * zinv % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def secret_expand(secret):
    h = sha512(secret)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def pubkey(secret):
    a, _ = secret_expand(secret)
    return compress(point_mul(a, G))


def sign(secret, msg):
    a, prefix = secret_expand(secret)
    A = compress(point_mul(a, G))
    r = int.from_bytes(sha512(prefix + msg), "little") % q
    R = compress(point_mul(r, G))
    h = int.from_bytes(sha512(R + A + msg), "little") % q
    s = (r + h * a) % q
    return R + int.to_bytes(s, 32, "little")


def point_decompress(s):
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % p)


def point_equal(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0


def verify(pub, msg, sig):
    if len(sig) != 64:
        return False
    A = point_decompress(pub)
    R = point_decompress(sig[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= q:
        return False
    h = int.from_bytes(sha512(sig[:32] + pub + msg), "little") % q
    return point_equal(point_mul(s, G), point_add(R, point_mul(h, A)))


# ------------------------------------------------------------------ apk signer cert
def der_tlv(buf, pos):
    tag = buf[pos]
    ln = buf[pos + 1]
    hdr = 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[pos + 2:pos + 2 + n], "big")
        hdr = 2 + n
    return tag, hdr, ln


def v1_cert(zf):
    for n in zf.namelist():
        u = n.upper()
        if u.startswith("META-INF/") and u.rsplit(".", 1)[-1] in ("RSA", "DSA", "EC"):
            b = zf.read(n)
            tag, h, l = der_tlv(b, 0)                      # ContentInfo
            pos = h
            t, h2, l2 = der_tlv(b, pos); pos += h2 + l2    # OID
            t, h2, l2 = der_tlv(b, pos); pos += h2         # [0]
            t, h2, l2 = der_tlv(b, pos); pos += h2         # SignedData SEQ
            for _ in range(4):                             # version, digestAlgs, contentInfo -> then [0] certs
                t, h2, l2 = der_tlv(b, pos)
                if t == 0xA0:
                    break
                pos += h2 + l2
            pos += h2                                      # into certs
            t, h2, l2 = der_tlv(b, pos)
            return b[pos:pos + h2 + l2]
    return None


def v2_cert(data):
    eocd = data.rfind(b"PK\x05\x06")
    if eocd < 0:
        return None
    cd_off = struct.unpack_from("<I", data, eocd + 16)[0]
    if data[cd_off - 16:cd_off] != b"APK Sig Block 42":
        return None
    size = struct.unpack_from("<Q", data, cd_off - 24)[0]
    start = cd_off - size - 8
    pos, end = start + 8, cd_off - 24
    found = {}
    while pos < end:
        ln = struct.unpack_from("<Q", data, pos)[0]
        bid = struct.unpack_from("<I", data, pos + 8)[0]
        found[bid] = data[pos + 12:pos + 8 + ln]
        pos += 8 + ln
    for bid in (0xF05368C0, 0x1B93AD61, 0x7109871A):
        v = found.get(bid)
        if v is None:
            continue
        o = 4                                   # signers len
        o += 4                                  # first signer len
        o += 4                                  # signed data len
        dl = struct.unpack_from("<I", v, o)[0]  # digests
        o += 4 + dl
        o += 4                                  # certs seq len
        cl = struct.unpack_from("<I", v, o)[0]
        return v[o + 4:o + 4 + cl]
    return None


def apk_cert_sha256(path):
    data = open(path, "rb").read()
    cert = v2_cert(data)
    if cert is None:
        cert = v1_cert(zipfile.ZipFile(io.BytesIO(data)))
    if cert is None:
        raise SystemExit("no signer certificate found")
    return hashlib.sha256(cert).hexdigest()


# ------------------------------------------------------------------ keys header
def read_keys_h():
    vals = {"AC_PUBKEY_HEX": "", "AC_SECRET_HEX": "", "AC_CERT_SHA256_HEX": ""}
    if os.path.exists(KEYS_H):
        for k in vals:
            m = re.search(r'#define %s "([0-9a-fA-F]*)"' % k, open(KEYS_H).read())
            if m:
                vals[k] = m.group(1)
    return vals


def write_keys_h(vals):
    txt = """// ac_keys.h - generated by tools/ac_tool.py (keygen / setcert). safe to commit: public data only.
#pragma once
// ed25519 public key that signs apps.json / libs.json
#define AC_PUBKEY_HEX "%(AC_PUBKEY_HEX)s"
// 16 random bytes mixed into AC_Key()/AC_Token(). change per build.
#define AC_SECRET_HEX "%(AC_SECRET_HEX)s"
// sha256 of the apk signer certificate. EMPTY = learning mode: the debug overlay prints the measured value, paste it here
// (or: python3 tools/ac_tool.py cert your.apk && python3 tools/ac_tool.py setcert <hex>)
#define AC_CERT_SHA256_HEX "%(AC_CERT_SHA256_HEX)s"
""" % vals
    open(KEYS_H, "w").write(txt)


# ------------------------------------------------------------------ commands
def cmd_keygen(a):
    if os.path.exists(SEED) and not a.force:
        raise SystemExit("keys/ac_ed25519.seed exists, use --force to replace")
    os.makedirs(os.path.dirname(SEED), exist_ok=True)
    seed = secrets.token_bytes(32)
    open(SEED, "w").write(seed.hex() + "\n")
    os.chmod(SEED, 0o600)
    vals = read_keys_h()
    vals["AC_PUBKEY_HEX"] = pubkey(seed).hex()
    vals["AC_SECRET_HEX"] = secrets.token_hex(16)
    write_keys_h(vals)
    print("pubkey", vals["AC_PUBKEY_HEX"])
    print("private seed in keys/ - never upload it")


def load_seed():
    return bytes.fromhex(open(SEED).read().strip())


def cmd_sign(a):
    src = json.load(open(a.src))
    ver = a.ver
    if ver is None:
        ver = 1
        if os.path.exists(a.out):
            try:
                old = json.loads(base64.b64decode(json.load(open(a.out))["payload"]))
                ver = int(old["ver"]) + 1
            except Exception:
                pass
    now = int(time.time())
    payload = {
        "t": a.kind, "ver": ver, "ts": now, "exp": now + int(a.days * 86400),
        "warn": src.get("warn", []), "block": src.get("block", []), "white": src.get("white", []),
    }
    pb = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    env = {"payload": base64.b64encode(pb).decode(), "sig": base64.b64encode(sign(load_seed(), pb)).decode()}
    with open(a.out, "w") as f:
        json.dump(env, f, indent=1)
        f.write("\n")
    print("signed %s ver=%d exp=%s -> %s" % (a.kind, ver, time.strftime("%Y-%m-%d", time.gmtime(payload["exp"])), a.out))


def cmd_show(a):
    env = json.load(open(a.file))
    pb = base64.b64decode(env["payload"])
    ok = verify(bytes.fromhex(read_keys_h()["AC_PUBKEY_HEX"]), pb, base64.b64decode(env["sig"]))
    print("signature:", "OK" if ok else "BAD")
    print(json.dumps(json.loads(pb), indent=1))


def cmd_cert(a):
    print(apk_cert_sha256(a.apk))


def cmd_setcert(a):
    h = a.hex.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", h):
        raise SystemExit("need 64 hex chars")
    vals = read_keys_h()
    vals["AC_CERT_SHA256_HEX"] = h
    write_keys_h(vals)
    print("cert set")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    k = sp.add_parser("keygen"); k.add_argument("--force", action="store_true"); k.set_defaults(f=cmd_keygen)
    s = sp.add_parser("sign"); s.add_argument("kind", choices=["apps", "libs"]); s.add_argument("src"); s.add_argument("out")
    s.add_argument("--ver", type=int); s.add_argument("--days", type=float, default=30); s.set_defaults(f=cmd_sign)
    sh = sp.add_parser("show"); sh.add_argument("file"); sh.set_defaults(f=cmd_show)
    c = sp.add_parser("cert"); c.add_argument("apk"); c.set_defaults(f=cmd_cert)
    sc = sp.add_parser("setcert"); sc.add_argument("hex"); sc.set_defaults(f=cmd_setcert)
    a = ap.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
