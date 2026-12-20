// ac_str.h - compile-time string obfuscation. AC_S("text") -> acs::Str (decrypted on the stack at use).
// the plaintext never lands in .rodata, `strings libAntiCheat.so` shows nothing useful.
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifndef AC_STR_KEY
#define AC_STR_KEY ((uint8_t)(__TIME__[7] * 17 + __TIME__[6] * 5 + __TIME__[4] * 3 + 0x5b))
#endif

namespace acs {

template <size_t N>
struct Enc {
  uint8_t b[N];
};

template <size_t N>
constexpr Enc<N> mk(const char (&s)[N], uint8_t k) {
  Enc<N> e{};
  for (size_t i = 0; i < N; i++) e.b[i] = (uint8_t)((uint8_t)s[i] ^ (uint8_t)(k + i * 29u));
  return e;
}

// noinline on purpose: stops the optimizer from folding the decrypt back into plaintext immediates
__attribute__((noinline, unused)) static void dec(char* out, size_t cap, const uint8_t* in, size_t n, uint8_t k) {
  size_t m = n < cap ? n : cap - 1;
  for (size_t i = 0; i < m; i++) out[i] = (char)(in[i] ^ (uint8_t)(k + i * 29u));
  out[m] = 0;
}

struct Str {
  char s[240];
  template <size_t N>
  Str(const Enc<N>& e, uint8_t k) {
    dec(s, sizeof(s), e.b, N, k);
  }
  const char* c() const { return s; }
  operator const char*() const { return s; }
};

}  // namespace acs

#define AC_S(lit)                                                         \
  ([]() -> acs::Str {                                                     \
    static constexpr auto e_ = acs::mk(lit, AC_STR_KEY);                  \
    return acs::Str(e_, AC_STR_KEY);                                      \
  }())
