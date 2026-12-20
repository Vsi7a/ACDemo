// ac_apk.cpp - signer certificate straight from the apk file (v3/v3.1/v2 signing block, v1 jar signature as fallback).
// read through raw syscalls, not through PackageManager (which LSPatch / signature-killer hooks lie to).
#include <string.h>
#include <zlib.h>

#include <algorithm>

#include "ac_crypto.h"
#include "ac_internal.h"

namespace ac {

static uint16_t u16(const uint8_t* p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t u32(const uint8_t* p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t u64(const uint8_t* p) { return u32(p) | (uint64_t)u32(p + 4) << 32; }

static bool rd_at(int fd, uint64_t off, void* b, size_t n) {
  size_t got = 0;
  while (got < n) {
    long r = acsys::prd(fd, (char*)b + got, n - got, off + got);
    if (r <= 0) return false;
    got += (size_t)r;
  }
  return true;
}

// signers seq -> first signer -> signed data -> digests, certificates -> first certificate
static bool first_cert(const uint8_t* v, size_t n, const uint8_t*& c, size_t& cl) {
  size_t o = 0;
  if (o + 12 > n) return false;
  o += 12;  // signers len, signer len, signed data len
  if (o + 4 > n) return false;
  uint32_t dl = u32(v + o);
  o += 4;
  if (o + dl > n) return false;
  o += dl;
  if (o + 8 > n) return false;
  o += 4;  // certs seq len
  cl = u32(v + o);
  o += 4;
  if (o + cl > n) return false;
  c = v + o;
  return true;
}

static bool der(const uint8_t* b, size_t n, size_t pos, uint8_t& tag, size_t& hdr, size_t& len) {
  if (pos + 2 > n) return false;
  tag = b[pos];
  size_t l = b[pos + 1];
  hdr = 2;
  if (l & 0x80) {
    size_t k = l & 0x7f;
    if (k == 0 || k > 4 || pos + 2 + k > n) return false;
    l = 0;
    for (size_t i = 0; i < k; i++) l = (l << 8) | b[pos + 2 + i];
    hdr = 2 + k;
  }
  len = l;
  return pos + hdr + len <= n;
}

// PKCS#7 SignedData -> first certificate (full DER TLV)
static bool pkcs7_first_cert(const uint8_t* b, size_t n, size_t& off, size_t& len) {
  uint8_t t;
  size_t h, l, pos = 0;
  if (!der(b, n, pos, t, h, l) || t != 0x30) return false;
  pos += h;
  if (!der(b, n, pos, t, h, l)) return false;
  pos += h + l;  // OID
  if (!der(b, n, pos, t, h, l) || t != 0xA0) return false;
  pos += h;
  if (!der(b, n, pos, t, h, l) || t != 0x30) return false;
  pos += h;  // SignedData
  for (int i = 0; i < 4; i++) {
    if (!der(b, n, pos, t, h, l)) return false;
    if (t == 0xA0) break;
    pos += h + l;
  }
  if (t != 0xA0) return false;
  pos += h;  // into certificates
  if (!der(b, n, pos, t, h, l) || t != 0x30) return false;
  off = pos;
  len = h + l;
  return true;
}

static bool v1_cert(int fd, const uint8_t* cd, size_t cdSize, std::vector<uint8_t>& cert) {
  size_t p = 0;
  while (p + 46 <= cdSize && u32(cd + p) == 0x02014b50) {
    uint16_t method = u16(cd + p + 10);
    uint32_t csz = u32(cd + p + 20), usz = u32(cd + p + 24);
    uint16_t nl = u16(cd + p + 28), el = u16(cd + p + 30), cl = u16(cd + p + 32);
    uint32_t lho = u32(cd + p + 42);
    if (p + 46 + nl > cdSize) break;
    std::string name((const char*)cd + p + 46, nl);
    std::string up;
    for (char ch : name) up += (char)toupper((unsigned char)ch);
    bool sig = up.compare(0, 9, "META-INF/") == 0 && up.size() > 4 &&
               (up.compare(up.size() - 4, 4, ".RSA") == 0 || up.compare(up.size() - 4, 4, ".DSA") == 0 ||
                up.compare(up.size() - 3, 3, ".EC") == 0);
    if (sig && csz < (1u << 20) && usz < (1u << 20)) {
      uint8_t lh[30];
      if (!rd_at(fd, lho, lh, 30) || u32(lh) != 0x04034b50) return false;
      uint64_t data = (uint64_t)lho + 30 + u16(lh + 26) + u16(lh + 28);
      std::vector<uint8_t> raw(csz), plain;
      if (csz && !rd_at(fd, data, raw.data(), csz)) return false;
      if (method == 0) {
        plain = raw;
      } else if (method == 8) {
        plain.resize(usz);
        z_stream zs;
        memset(&zs, 0, sizeof(zs));
        if (inflateInit2(&zs, -15) != Z_OK) return false;
        zs.next_in = raw.data();
        zs.avail_in = csz;
        zs.next_out = plain.data();
        zs.avail_out = usz;
        int r = inflate(&zs, Z_FINISH);
        inflateEnd(&zs);
        if (r != Z_STREAM_END) return false;
      } else {
        return false;
      }
      size_t off, len;
      if (!pkcs7_first_cert(plain.data(), plain.size(), off, len)) return false;
      cert.assign(plain.begin() + off, plain.begin() + off + len);
      return true;
    }
    p += 46 + nl + el + cl;
  }
  return false;
}

bool apk_cert_sha256(const std::string& path, uint8_t out[32], std::string& why) {
  int fd = acsys::open_ro(path.c_str());
  if (fd < 0) {
    why = "open";
    return false;
  }
  struct Guard {
    int fd;
    ~Guard() { acsys::cl(fd); }
  } guard{fd};
  int64_t sz = acsys::fsize(fd);
  if (sz < 22) {
    why = "size";
    return false;
  }
  size_t tail = (size_t)std::min<int64_t>(sz, 65557);
  std::vector<uint8_t> t(tail);
  if (!rd_at(fd, (uint64_t)sz - tail, t.data(), tail)) {
    why = "read";
    return false;
  }
  long e = -1;
  for (long i = (long)tail - 22; i >= 0; i--)
    if (u32(&t[i]) == 0x06054b50) {
      e = i;
      break;
    }
  if (e < 0) {
    why = "eocd";
    return false;
  }
  uint32_t cdSize = u32(&t[e + 12]), cdOff = u32(&t[e + 16]);
  if ((uint64_t)cdOff + cdSize > (uint64_t)sz) {
    why = "cd";
    return false;
  }

  // v2 / v3 / v3.1 signing block sits right before the central directory
  if (cdOff >= 32) {
    uint8_t foot[24];
    if (rd_at(fd, cdOff - 24, foot, 24) && memcmp(foot + 8, "APK Sig Block 42", 16) == 0) {
      uint64_t bsz = u64(foot);
      if (bsz >= 24 && bsz < (8u << 20) && bsz + 8 <= cdOff) {
        uint64_t start = cdOff - bsz - 8;
        size_t len = (size_t)(bsz - 24);
        std::vector<uint8_t> blk(len);
        if (len && rd_at(fd, start + 8, blk.data(), len)) {
          const uint8_t* best[3] = {nullptr, nullptr, nullptr};  // v3, v3.1, v2
          size_t bl[3] = {0, 0, 0};
          size_t pos = 0;
          while (pos + 12 <= len) {
            uint64_t l = u64(&blk[pos]);
            uint32_t id = u32(&blk[pos + 8]);
            if (l < 4 || pos + 8 + l > len) break;
            int k = id == 0xf05368c0 ? 0 : id == 0x1b93ad61 ? 1 : id == 0x7109871a ? 2 : -1;
            if (k >= 0) {
              best[k] = &blk[pos + 12];
              bl[k] = (size_t)(l - 4);
            }
            pos += 8 + (size_t)l;
          }
          for (int k = 0; k < 3; k++) {
            const uint8_t* c;
            size_t cl;
            if (best[k] && first_cert(best[k], bl[k], c, cl)) {
              accr::sha256(c, cl, out);
              return true;
            }
          }
        }
      }
    }
  }

  // v1 jar signature fallback (apks built by older tooling / AIDE)
  std::vector<uint8_t> cd(cdSize);
  if (cdSize && cdSize < (8u << 20) && rd_at(fd, cdOff, cd.data(), cdSize)) {
    std::vector<uint8_t> cert;
    if (v1_cert(fd, cd.data(), cdSize, cert)) {
      accr::sha256(cert.data(), cert.size(), out);
      return true;
    }
  }
  why = "nosig";
  return false;
}

}  // namespace ac
