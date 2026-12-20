// ac_crypto.h - sha256/sha512, ed25519 verify (tweetnacl-style, public domain algorithm), base64, hex
#pragma once
#include <stddef.h>
#include <stdint.h>

#include <string>
#include <vector>

namespace accr {

struct Sha256 {
  uint32_t h[8];
  uint8_t b[64];
  uint64_t n;
  size_t f;
  void init();
  void add(const void* d, size_t len);
  void fin(uint8_t out[32]);
};

void sha256(const void* d, size_t n, uint8_t out[32]);
void sha512(const void* d, size_t n, uint8_t out[64]);

// sig = R||S (64 bytes), pk 32 bytes. rejects S >= L.
bool ed25519_verify(const uint8_t sig[64], const uint8_t* msg, size_t n, const uint8_t pk[32]);

bool b64dec(const std::string& s, std::vector<uint8_t>& out);
bool hexdec(const char* s, uint8_t* out, size_t n);  // exactly n bytes, else false
std::string hexenc(const uint8_t* d, size_t n);

}  // namespace accr
