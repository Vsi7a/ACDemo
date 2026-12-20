// ac_sys.h - direct syscalls (svc 0 / syscall) so libc-level hooks on open/read/etc can't lie to our own checks.
// aarch64 + x86_64 go raw. anything else falls back to libc syscall() (ship arm64-v8a only).
#pragma once
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <string>

#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif

namespace acsys {

static inline long sc(long n, long a = 0, long b = 0, long c = 0, long d = 0, long e = 0, long f = 0) {
#if defined(__aarch64__)
  register long x8 __asm__("x8") = n;
  register long x0 __asm__("x0") = a;
  register long x1 __asm__("x1") = b;
  register long x2 __asm__("x2") = c;
  register long x3 __asm__("x3") = d;
  register long x4 __asm__("x4") = e;
  register long x5 __asm__("x5") = f;
  __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
  return x0;
#elif defined(__x86_64__)
  long ret;
  register long r10 __asm__("r10") = d;
  register long r8 __asm__("r8") = e;
  register long r9 __asm__("r9") = f;
  __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
  return ret;
#else
  long r = ::syscall(n, a, b, c, d, e, f);
  return r == -1 ? -(long)errno : r;
#endif
}

static inline int open_ro(const char* p) { return (int)sc(__NR_openat, AT_FDCWD, (long)p, O_RDONLY | O_CLOEXEC, 0); }
static inline long rd(int fd, void* b, size_t n) { return sc(__NR_read, fd, (long)b, (long)n); }
static inline long prd(int fd, void* b, size_t n, uint64_t off) { return sc(__NR_pread64, fd, (long)b, (long)n, (long)off); }
static inline void cl(int fd) {
  if (fd >= 0) sc(__NR_close, fd);
}
static inline int64_t fsize(int fd) { return sc(__NR_lseek, fd, 0, SEEK_END); }
static inline int exists(const char* p) { return (int)sc(__NR_faccessat, AT_FDCWD, (long)p, F_OK, 0); }  // 0 / -ENOENT / -EACCES

static inline int64_t mono_ms() {
  struct timespec ts;
  sc(__NR_clock_gettime, CLOCK_MONOTONIC, (long)&ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static inline int64_t real_s() {
  struct timespec ts;
  sc(__NR_clock_gettime, CLOCK_REALTIME, (long)&ts);
  return ts.tv_sec;
}
static inline void sleep_ms(int ms) {
  struct timespec ts;
  ts.tv_sec = ms / 1000;
  ts.tv_nsec = (long)(ms % 1000) * 1000000L;
  sc(__NR_nanosleep, (long)&ts, 0);
}
static inline void kill_self() {
  long pid = sc(__NR_getpid);
  sc(__NR_kill, pid, 9);
}

// whole file (works for /proc files that report size 0)
static inline bool slurp(const char* path, std::string& out, size_t cap = 4u << 20) {
  int fd = open_ro(path);
  if (fd < 0) return false;
  out.clear();
  char buf[8192];
  for (;;) {
    long n = rd(fd, buf, sizeof(buf));
    if (n <= 0) break;
    out.append(buf, (size_t)n);
    if (out.size() > cap) break;
  }
  cl(fd);
  return true;
}

// xorshift64*, seeded from time/pid/stack address
static inline uint64_t& rng_state() {
  static uint64_t s = 0;
  return s;
}
static inline uint32_t rnd() {
  uint64_t& s = rng_state();
  if (!s) {
    int local;
    s = (uint64_t)mono_ms() * 0x9E3779B97F4A7C15ULL ^ (uint64_t)sc(__NR_getpid) << 32 ^ (uint64_t)(uintptr_t)&local;
    if (!s) s = 88172645463325252ULL;
  }
  s ^= s >> 12;
  s ^= s << 25;
  s ^= s >> 27;
  return (uint32_t)((s * 2685821657736338717ULL) >> 32);
}
static inline int rnd_range(int lo, int hi) { return hi <= lo ? lo : lo + (int)(rnd() % (uint32_t)(hi - lo + 1)); }

}  // namespace acsys
