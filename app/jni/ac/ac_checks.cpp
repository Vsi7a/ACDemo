// ac_checks.cpp - the individual detections. every one reports into ac::report(), none decide anything on their own.
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include <algorithm>

#include "ac_crypto.h"
#include "ac_internal.h"
#include "ac_keys.h"

#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif

#ifndef R_AARCH64_GLOB_DAT
#define R_AARCH64_GLOB_DAT 1025
#define R_AARCH64_JUMP_SLOT 1026
#endif
#ifndef R_X86_64_GLOB_DAT
#define R_X86_64_GLOB_DAT 6
#define R_X86_64_JUMP_SLOT 7
#endif

namespace ac {

static void marker_fn() {}  // address inside our own text, used to find our own module

// ------------------------------------------------------------------ helpers
std::string lower(const std::string& s) {
  std::string r = s;
  for (char& c : r)
    if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
  return r;
}

bool lower_contains(const std::string& hay, const std::string& needle) {
  if (needle.empty()) return false;
  return lower(hay).find(lower(needle)) != std::string::npos;
}

bool match_entry(const std::string& name, const std::string& pat) {
  if (pat.empty()) return false;
  if (pat[pat.size() - 1] == '*') return name.compare(0, pat.size() - 1, pat, 0, pat.size() - 1) == 0;
  return name == pat;
}

static std::string base_name(const std::string& p) {
  size_t k = p.rfind('/');
  return k == std::string::npos ? p : p.substr(k + 1);
}

static bool starts(const std::string& s, const std::string& p) { return s.compare(0, p.size(), p) == 0; }

static bool in_white(const std::string& path) {
  for (const std::string& w : ctx().lists[1].white)
    if (lower_contains(path, w)) return true;
  return false;
}

bool read_maps(std::vector<MapEnt>& out) {
  std::string txt;
  if (!acsys::slurp(AC_S("/proc/self/maps"), txt, 16u << 20)) return false;
  out.clear();
  size_t i = 0;
  while (i < txt.size()) {
    size_t e = txt.find('\n', i);
    if (e == std::string::npos) e = txt.size();
    std::string line = txt.substr(i, e - i);
    i = e + 1;
    unsigned long long s, en, off;
    char perm[8];
    int n = 0;
    if (sscanf(line.c_str(), "%llx-%llx %4s %llx %*s %*s %n", &s, &en, perm, &off, &n) < 4) continue;
    MapEnt m;
    m.s = s;
    m.e = en;
    m.off = off;
    memcpy(m.perm, perm, 4);
    m.perm[4] = 0;
    if (n > 0 && (size_t)n < line.size()) m.path = line.substr((size_t)n);
    out.push_back(m);
  }
  return !out.empty();
}

bool is_jit_name(const std::string& p) {
  return p.find("jit-cache") != std::string::npos || p.find("jit-zygote-cache") != std::string::npos ||
         starts(p, "[anon:dalvik-") || starts(p, "[anon:art");
}

bool path_allowed_exec(const std::string& path) {
  if (path.empty()) return false;
  if (path[0] == '[') return starts(path, "[vdso]") || starts(path, "[vsyscall]") || starts(path, "[anon:dalvik-") || starts(path, "[anon:art");
  if (path.size() > 10 && path.compare(path.size() - 10, 10, " (deleted)") == 0) return is_jit_name(path);
  static const char* const kRoots[] = {"/system/", "/system_ext/", "/apex/", "/vendor/", "/product/", "/odm/", "/bionic/",
                                       "/data/dalvik-cache/", "/data/misc/apexdata/", "/data/vendor/", "/linkerconfig/"};
  for (const char* r : kRoots)
    if (starts(path, r)) return true;
  if (starts(path, "/memfd:") || starts(path, "/dev/ashmem/")) return is_jit_name(path);
  Ctx& c = ctx();
  if (!c.appDir.empty() && starts(path, c.appDir)) return true;
  if (starts(path, "/data/app/") &&
      (path.find("com.google.android.webview") != std::string::npos || path.find("trichromelibrary") != std::string::npos ||
       path.find("com.android.chrome") != std::string::npos || path.find("com.android.webview") != std::string::npos))
    return true;
  for (const std::string& a : c.extraExecAllow)
    if (starts(path, a)) return true;
#ifdef AC_HOST_TEST
  if (const char* e = getenv("AC_TEST_ALLOW")) {  // colon separated prefixes (the JVM maps a lot of odd stuff)
    std::string l = e;
    size_t i = 0;
    while (i <= l.size()) {
      size_t k = l.find(':', i);
      if (k == std::string::npos) k = l.size();
      if (k > i && starts(path, l.substr(i, k - i))) return true;
      i = k + 1;
    }
  }
#endif
  return false;
}

static std::vector<std::string> builtin_lib_keywords() {
  return {AS("frida"), AS("gum-js"), AS("linjector"), AS("xposed"), AS("lsposed"), AS("lspd"), AS("riru"),
          AS("zygisk"), AS("substrate"), AS("sandhook"), AS("edxp"), AS("dobby")};
}

// ------------------------------------------------------------------ maps
static const MapEnt* covering(const std::vector<MapEnt>& v, uint64_t addr) {
  for (const MapEnt& m : v)
    if (addr >= m.s && addr < m.e) return &m;
  return nullptr;
}

static bool seen_in_baseline(const MapEnt& m) {
  for (const MapEnt& b : ctx().baseline) {
    if (b.e <= m.s || b.s >= m.e) continue;  // no overlap
    if (b.path == m.path) return true;
  }
  return false;
}

void check_maps(bool boot) {
  Ctx& c = ctx();
  std::vector<MapEnt> cur;
  if (!read_maps(cur)) {
    report(E402, 40, false, C_ENV, "maps");
    return;
  }
  if (boot) c.baseline = cur;
  const std::vector<std::string> kws = builtin_lib_keywords();
  const Lists& L = c.lists[1];

  for (const MapEnt& m : cur) {
    const std::string& path = m.path;
    if (!path.empty() && path[0] != '[') {
      if (in_white(path)) continue;
      // 1) signed list (Block = hard, Warn = soft)
      for (const std::string& b : L.block)
        if (lower_contains(path, b)) report(E300, 100, true, C_LIBS, b);
      for (const std::string& w : L.warn)
        if (lower_contains(path, w)) report(E301, cfg::kWarnWeight, false, C_LIBS, w);
      // 2) built-in names (frida & friends), hard
      for (const std::string& k : kws)
        if (lower_contains(base_name(path), k) || lower_contains(path, "/" + k)) report(E300, 100, true, C_LIBS, k);
    }
    if (!m.x()) continue;

    bool novel = !boot && !seen_in_baseline(m);
    if (path.empty()) {  // anonymous executable memory
#ifdef AC_HOST_TEST
      if (getenv("AC_TEST_ANON_OK")) continue;  // the host JVM jits into anonymous memory, ART on android uses named jit-cache
#endif
      if (m.w()) report(E600, cfg::kAnonExecWeight + (novel ? 10 : 0), false, C_ODD, novel ? "anon-rwx-new" : "anon-rwx");
      else if (novel) report(E600, cfg::kAnonExecWeight, false, C_ODD, "anon-x-new");
      continue;
    }
    if (is_jit_name(path) || path[0] == '[') continue;
    if (!path_allowed_exec(path)) {
      // present at boot = soft (odd but we can't tell), appeared after start = injection, hard
      if (novel) report(E600, 100, true, C_INJ, base_name(path));
      else report(E600, cfg::kOddPathWeight, false, C_ODD, base_name(path));
    }
  }

  // our own text must stay exactly r-xp
  for (const Seg& g : c.segs) {
    const MapEnt* m = covering(cur, g.s);
    if (!m || strcmp(m->perm, "r-xp") != 0) report(E601, 100, true, C_INJ, g.tag + ":perm");
  }
}

// ------------------------------------------------------------------ /proc/self/status, threads
void check_proc_status() {
  std::string st;
  if (!acsys::slurp(AC_S("/proc/self/status"), st, 1u << 16)) return;
  size_t k = st.find(AS("TracerPid:"));
  if (k == std::string::npos) return;
  long pid = strtol(st.c_str() + k + 10, nullptr, 10);
  if (pid != 0) report(E603, 100, true, C_INJ, "tracer");
}

struct LinuxDirent64 {
  uint64_t ino;
  int64_t off;
  uint16_t reclen;
  uint8_t type;
  char name[1];
};

void check_threads() {
  int fd = (int)acsys::sc(__NR_openat, AT_FDCWD, (long)(const char*)AC_S("/proc/self/task"), O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
  if (fd < 0) return;
  int gmain = 0, gdbus = 0;
  char buf[4096];
  for (;;) {
    long n = acsys::sc(__NR_getdents64, fd, (long)buf, sizeof(buf));
    if (n <= 0) break;
    for (long p = 0; p < n;) {
      LinuxDirent64* d = (LinuxDirent64*)(buf + p);
      p += d->reclen;
      if (d->name[0] < '0' || d->name[0] > '9') continue;
      std::string path = AS("/proc/self/task/") + d->name + AS("/comm");
      std::string comm;
      if (!acsys::slurp(path.c_str(), comm, 256)) continue;
      while (!comm.empty() && (comm[comm.size() - 1] == '\n' || comm[comm.size() - 1] == ' ')) comm.erase(comm.size() - 1);
      if (comm == AS("gum-js-loop") || starts(comm, AS("pool-frida")) || starts(comm, AS("frida")) || comm == AS("pool-spawner"))
        report(E604, 100, true, C_INJ, "thread:" + comm);
      else if (comm == AS("gmain")) gmain++;
      else if (comm == AS("gdbus")) gdbus++;
    }
  }
  acsys::cl(fd);
  if (gmain && gdbus) report(E604, 100, true, C_INJ, "thread:gmain+gdbus");
  else if (gmain || gdbus) report(E604, 40, false, C_INJ, "thread:glib");
}

// ------------------------------------------------------------------ hooks
static bool module_ok(uintptr_t addr) {
  Dl_info di;
  if (!dladdr((void*)addr, &di) || !di.dli_fname) return false;
  std::string n = di.dli_fname;
  return n.find("/libc.") != std::string::npos || n.find("/libdl.") != std::string::npos || n.find("/libm.") != std::string::npos ||
         n.find("linker") != std::string::npos || n.find("/ld-") != std::string::npos;
}

bool hook_a64(const uint32_t* in, uintptr_t pc, bool (*ok)(uintptr_t)) {
  auto isBR = [](uint32_t x) {
    uint32_t rn = (x >> 5) & 31;
    return (x & 0xFFFFFC1Fu) == 0xD61F0000u && (rn == 16 || rn == 17);
  };
  uint32_t i0 = in[0];
  uint32_t rd = i0 & 31;
  bool x16 = rd == 16 || rd == 17;
  if ((i0 & 0xFF000000u) == 0x58000000u && x16 && isBR(in[1])) return true;  // ldr x16, =tramp ; br x16
  if ((i0 & 0x9F000000u) == 0x90000000u && x16)                               // adrp x16 ... br x16
    for (int k = 1; k < 4; k++)
      if (isBR(in[k])) return true;
  if ((i0 & 0xFF800000u) == 0xD2800000u && x16)                               // movz x16 ... br x16
    for (int k = 1; k < 5; k++)
      if (isBR(in[k])) return true;
  if ((i0 & 0xFC000000u) == 0x14000000u) {                                    // b <target>: must stay inside libc/libdl/linker
    int64_t imm = (int64_t)((int32_t)(i0 << 6) >> 6);
    return !ok(pc + (uintptr_t)(imm * 4));
  }
  return false;
}

bool hook_x64(const uint8_t* c, uintptr_t pc, bool (*ok)(uintptr_t)) {
  if (c[0] == 0xF3 && c[1] == 0x0F && c[2] == 0x1E && c[3] == 0xFA) {  // endbr64
    c += 4;
    pc += 4;
  }
  if (c[0] == 0xCC) return true;
  if (c[0] == 0xFF && c[1] == 0x25) return true;
  if (c[0] == 0x48 && c[1] == 0xB8 && c[10] == 0xFF && c[11] == 0xE0) return true;
  if (c[0] == 0x49 && c[1] == 0xBB && c[10] == 0x41 && c[11] == 0xFF && c[12] == 0xE3) return true;
  if (c[0] == 0x68 && c[5] == 0xC3) return true;
  if (c[0] == 0xE9) {
    int32_t rel;
    memcpy(&rel, c + 1, 4);
    return !ok(pc + 5 + (intptr_t)rel);
  }
  return false;
}

static const char* const kProbeFns[] = {"open", "openat", "read", "fopen", "mmap", "mprotect", "readlink", "access", "ptrace"};

static void check_got_own_module() {
  if (sizeof(void*) != 8) return;
  struct Arg {
    uintptr_t addr;
    bool done;
  } arg = {(uintptr_t)&marker_fn, false};
  dl_iterate_phdr(
      [](struct dl_phdr_info* info, size_t, void* data) -> int {
        Arg* a = (Arg*)data;
        uintptr_t lo = ~(uintptr_t)0, hi = 0;
        const ElfW(Phdr)* dynp = nullptr;
        for (int i = 0; i < info->dlpi_phnum; i++) {
          const ElfW(Phdr)& ph = info->dlpi_phdr[i];
          if (ph.p_type == PT_LOAD) {
            lo = std::min<uintptr_t>(lo, info->dlpi_addr + ph.p_vaddr);
            hi = std::max<uintptr_t>(hi, info->dlpi_addr + ph.p_vaddr + ph.p_memsz);
          } else if (ph.p_type == PT_DYNAMIC) {
            dynp = &ph;
          }
        }
        if (!dynp || a->addr < lo || a->addr >= hi) return 0;
        uintptr_t bias = info->dlpi_addr;
        auto absp = [&](uintptr_t v) { return v >= bias && bias ? v : v + bias; };  // glibc relocates d_ptr in place, bionic doesn't
        const ElfW(Dyn)* dyn = (const ElfW(Dyn)*)(bias + dynp->p_vaddr);
        uintptr_t strtab = 0, symtab = 0, rela = 0, jmprel = 0;
        size_t relasz = 0, pltrelsz = 0;
        for (; dyn->d_tag != DT_NULL; dyn++) {
          switch (dyn->d_tag) {
            case DT_STRTAB: strtab = absp(dyn->d_un.d_ptr); break;
            case DT_SYMTAB: symtab = absp(dyn->d_un.d_ptr); break;
            case DT_RELA: rela = absp(dyn->d_un.d_ptr); break;
            case DT_RELASZ: relasz = dyn->d_un.d_val; break;
            case DT_JMPREL: jmprel = absp(dyn->d_un.d_ptr); break;
            case DT_PLTRELSZ: pltrelsz = dyn->d_un.d_val; break;
          }
        }
        if (!strtab || !symtab) return 1;
        static const char* const kWatch[] = {"open", "openat", "read", "fopen", "mmap", "mprotect", "dlopen", "dlsym", "dl_iterate_phdr",
                                             "dladdr", "ptrace", "kill", "access", "readlink", "clock_gettime", "fork", "pthread_create"};
        auto scan = [&](uintptr_t tab, size_t sz) {
          for (size_t o = 0; tab && o + sizeof(ElfW(Rela)) <= sz; o += sizeof(ElfW(Rela))) {
            const ElfW(Rela)* r = (const ElfW(Rela)*)(tab + o);
            unsigned type = (unsigned)ELF64_R_TYPE(r->r_info);
            if (type != R_AARCH64_JUMP_SLOT && type != R_AARCH64_GLOB_DAT && type != R_X86_64_JUMP_SLOT && type != R_X86_64_GLOB_DAT) continue;
            const ElfW(Sym)* sym = (const ElfW(Sym)*)symtab + ELF64_R_SYM(r->r_info);
            const char* name = (const char*)strtab + sym->st_name;
            bool watched = false;
            for (const char* w : kWatch)
              if (strcmp(name, w) == 0) watched = true;
            if (!watched) continue;
            uintptr_t val = *(uintptr_t*)(bias + r->r_offset);
            if (val >= lo && val < hi) continue;  // lazy binding, still points at our own PLT stub
            if (!module_ok(val)) report(E605, 100, true, C_INJ, std::string("got:") + name);
          }
        };
        scan(rela, relasz);
        scan(jmprel, pltrelsz);
        a->done = true;
        return 1;
      },
      &arg);
}

void check_hooks() {
  for (const char* name : kProbeFns) {
    void* fn = dlsym(RTLD_DEFAULT, name);
    if (!fn) continue;
    if (!module_ok((uintptr_t)fn)) {  // LD_PRELOAD / symbol interposition
      report(E605, 100, true, C_INJ, std::string("interpose:") + name);
      continue;
    }
    bool hooked = false;
#if defined(__aarch64__)
    hooked = hook_a64((const uint32_t*)fn, (uintptr_t)fn, module_ok);
#elif defined(__x86_64__)
    hooked = hook_x64((const uint8_t*)fn, (uintptr_t)fn, module_ok);
#endif
    if (hooked) report(E605, 100, true, C_INJ, std::string("prologue:") + name);
  }
  check_got_own_module();
}

// ------------------------------------------------------------------ own text vs file on disk
static bool add_seg_for_addr(uintptr_t addr, const char* tag) {
  Ctx& c = ctx();
  for (const Seg& g : c.segs)
    if (g.tag == tag) return true;
  std::vector<MapEnt> cur;
  if (!read_maps(cur)) return false;
  const MapEnt* m = covering(cur, addr);
  if (!m || !m->x() || m->path.empty() || m->path[0] == '[') return false;
  c.segs.push_back(Seg{m->s, m->e, m->off, m->path, tag});
  return true;
}

void discover_segments() {
  add_seg_for_addr((uintptr_t)&marker_fn, "ac");
  Ctx& c = ctx();
  bool haveGame = false;
  for (const Seg& g : c.segs)
    if (g.tag == "game") haveGame = true;
  if (haveGame) return;
  void* h = dlopen(AC_S("libGame.so"), RTLD_NOLOAD | RTLD_LAZY);
  if (!h) return;
  void* a = dlsym(h, AC_S("JNI_OnLoad"));
  if (a) add_seg_for_addr((uintptr_t)a, "game");
  dlclose(h);
}

// compares [from, from+len) of the segment in memory with the same bytes in the file. true = identical
static bool seg_matches_disk(const Seg& g, uint64_t from, uint64_t len) {
  int fd = acsys::open_ro(g.path.c_str());
  if (fd < 0) return true;  // can't judge (e.g. replaced file), the apk signature check owns that case
  int64_t fsz = acsys::fsize(fd);
  bool same = true;
  uint64_t base = g.off + from;
  if (fsz < 0 || base >= (uint64_t)fsz) {
    acsys::cl(fd);
    return true;
  }
  if (base + len > (uint64_t)fsz) len = (uint64_t)fsz - base;
  std::vector<uint8_t> buf(65536);
  const uint8_t* mem = (const uint8_t*)(uintptr_t)(g.s + from);
  for (uint64_t done = 0; done < len && same;) {
    size_t n = (size_t)std::min<uint64_t>(buf.size(), len - done);
    long r = acsys::prd(fd, buf.data(), n, base + done);
    if (r <= 0) break;
    for (long i = 0; i < r; i++)
      if (buf[i] != mem[done + i]) {
        same = false;
        break;
      }
    done += (uint64_t)r;
  }
  acsys::cl(fd);
  return same;
}

void check_integrity(bool full) {
  discover_segments();
  for (const Seg& g : ctx().segs) {
    uint64_t size = g.e - g.s;
    if (full) {
      if (!seg_matches_disk(g, 0, size)) report(E601, 100, true, C_INJ, g.tag + ":text");
    } else {  // one random 4k page per light pass
      uint64_t pages = (size + 4095) / 4096;
      uint64_t pg = acsys::rnd() % (pages ? pages : 1);
      uint64_t from = pg * 4096;
      if (!seg_matches_disk(g, from, std::min<uint64_t>(4096, size - from))) report(E601, 100, true, C_INJ, g.tag + ":page");
    }
  }
}

// ------------------------------------------------------------------ time (speedhack)
bool speed_drift(int64_t libcDelta, int64_t rawDelta) {
  int64_t diff = libcDelta > rawDelta ? libcDelta - rawDelta : rawDelta - libcDelta;
  int64_t tol = std::max<int64_t>(cfg::kSpeedToleranceMs, rawDelta / 100);
  return diff > tol;
}

void check_time() {
  static int64_t pl = -1, pr = -1;
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);  // libc (what a speedhack hooks)
  int64_t l = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
  int64_t r = acsys::mono_ms();         // raw syscall (what it can't easily reach)
  if (pl >= 0 && speed_drift(l - pl, r - pr)) report(E606, 100, true, C_INJ, "clock");
  pl = l;
  pr = r;
}

// ------------------------------------------------------------------ root / mounts / props / emulator
static std::string prop(const char* key) {
#ifdef __ANDROID__
  char v[PROP_VALUE_MAX] = {0};
  __system_property_get(key, v);
  return v;
#else
  (void)key;
  return "";
#endif
}

void check_env_native() {
  std::vector<std::string> su = {AS("/system/bin/su"), AS("/system/xbin/su"), AS("/sbin/su"), AS("/su/bin/su"), AS("/system_ext/bin/su"),
                                 AS("/vendor/bin/su"), AS("/data/local/bin/su"), AS("/data/local/xbin/su"), AS("/data/local/su"),
                                 AS("/system/app/Superuser.apk"), AS("/sbin/.magisk")};
  for (const std::string& p : su)
    if (acsys::exists(p.c_str()) == 0) report(E710, cfg::kRootWeight, false, C_ENV, p);

  std::string mi;
  if (acsys::slurp(AC_S("/proc/self/mountinfo"), mi, 2u << 20)) {
    std::string l = lower(mi);
    const std::string keys[] = {AS("magisk"), AS("kernelsu"), AS("ksu"), AS("zygisk"), AS("/data/adb/modules"), AS("apatch")};
    for (const std::string& k : keys)
      if (l.find(k) != std::string::npos) {
        report(E711, cfg::kMountWeight, false, C_ENV, k);
        break;
      }
  }

  // properties (hookable, so soft weights only)
  if (prop(AC_S("ro.debuggable")) == "1") report(E712, cfg::kPropWeight, false, C_ENV, "debuggable");
  if (prop(AC_S("ro.secure")) == "0") report(E712, cfg::kPropWeight, false, C_ENV, "insecure");
  if (lower(prop(AC_S("ro.build.tags"))).find("test-keys") != std::string::npos) report(E712, 15, false, C_ENV, "test-keys");

  bool emu = false;
  std::string hw = lower(prop(AC_S("ro.hardware"))), model = lower(prop(AC_S("ro.product.model"))), manu = lower(prop(AC_S("ro.product.manufacturer")));
  if (prop(AC_S("ro.kernel.qemu")) == "1") emu = true;
  if (hw == AS("goldfish") || hw == AS("ranchu") || hw == AS("vbox86")) emu = true;
  if (model.find(AS("sdk_gphone")) != std::string::npos || model.find(AS("emulator")) != std::string::npos ||
      model.find(AS("android sdk built for")) != std::string::npos || manu.find(AS("genymotion")) != std::string::npos)
    emu = true;
  const std::string emuFiles[] = {AS("/dev/qemu_pipe"), AS("/dev/socket/qemud"), AS("/dev/goldfish_pipe"), AS("/sys/qemu_trace")};
  for (const std::string& f : emuFiles)
    if (acsys::exists(f.c_str()) == 0) emu = true;
  if (emu) report(E700, cfg::kBlockEmulator ? 100 : cfg::kEmuWeight, cfg::kBlockEmulator, C_ENV, "emulator");
}

// ------------------------------------------------------------------ frida server port
void check_frida_port() {
  int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (s < 0) return;
  sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_port = htons(27042);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int r = connect(s, (sockaddr*)&a, sizeof(a));
  bool open_ = r == 0;
  if (r < 0 && errno == EINPROGRESS) {
    struct pollfd p = {s, POLLOUT, 0};
    if (poll(&p, 1, 150) == 1) {
      int err = 1;
      socklen_t l = sizeof(err);
      getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &l);
      open_ = err == 0;
    }
  }
  close(s);
  if (open_) report(E604, 100, true, C_INJ, "port:27042");
}

// ------------------------------------------------------------------ apk signature
static std::string dirname_of(const std::string& p) {
  size_t k = p.rfind('/');
  return k == std::string::npos ? "" : p.substr(0, k + 1);
}

void check_apk() {
  Ctx& c = ctx();
  std::vector<MapEnt> cur;
  std::string fromMaps;
  if (read_maps(cur))
    for (const MapEnt& m : cur) {
      const std::string& p = m.path;
      if (p.size() > 8 && p.compare(p.size() - 8, 8, "base.apk") == 0 && (c.pkg.empty() || p.find(c.pkg) != std::string::npos)) {
        fromMaps = p;
        break;
      }
    }
  std::string path = !fromMaps.empty() ? fromMaps : c.apkJava;
  if (path.empty()) {
    report(E402, 40, false, C_ENV, "apk-path");
    return;
  }
  if (!fromMaps.empty() && !c.apkJava.empty() && fromMaps != c.apkJava) report(E403, 40, false, C_ENV, "apk-path-mismatch");
  if (c.appDir.empty()) c.appDir = dirname_of(path);

  uint8_t h[32];
  std::string why;
  if (!apk_cert_sha256(path, h, why)) {
    report(E402, 40, false, C_ENV, why);
    return;
  }
  c.measuredCert = accr::hexenc(h, 32);
  uint8_t want[32];
  std::string wantHex = AC_S(AC_CERT_SHA256_HEX).c();
#ifdef AC_HOST_TEST
  if (const char* e = getenv("AC_TEST_CERT")) wantHex = e;  // jvm harness: empty = learning mode
  if (!c.certOverride.empty()) wantHex = c.certOverride;
#endif
  if (wantHex.empty()) {
    c.certLearning = true;
    return;
  }
  if (!accr::hexdec(wantHex.c_str(), want, 32)) {
    report(E402, 40, false, C_ENV, "bad-expected-cert");
    return;
  }
  uint8_t diff = 0;
  for (int i = 0; i < 32; i++) diff |= h[i] ^ want[i];
  if (diff) report(E400, 100, true, C_ENV, "");
}

}  // namespace ac
