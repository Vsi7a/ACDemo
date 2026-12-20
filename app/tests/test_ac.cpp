// host tests: every detection is exercised against a real "attack" in a forked child (so injected libs / patched pages don't leak between cases)
#include <dlfcn.h>
#include <link.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <fstream>
#include <sstream>

#include "../jni/ac/ac_crypto.h"
#include "../jni/ac/ac_internal.h"

using namespace ac;

static int g_pass = 0, g_fail = 0;
#define CHECK(c, msg)                                                  \
  do {                                                                 \
    if (c) g_pass++;                                                   \
    else {                                                             \
      g_fail++;                                                        \
      printf("    FAIL line %d: %s\n", __LINE__, msg);                 \
    }                                                                  \
  } while (0)

static const char* FIX = "tests/fix/";
static std::string slurp_file(const std::string& p) {
  std::ifstream f(p, std::ios::binary);
  std::stringstream ss;
  ss << f.rdbuf();
  return ss.str();
}
static std::string absp(const std::string& p) {
  char b[4096];
  return realpath(p.c_str(), b) ? b : p;
}
static bool has(int code, const std::string& arg = "") {
  for (const Finding& f : findings())
    if (f.code == code && (arg.empty() || f.arg.find(arg) != std::string::npos)) return true;
  return false;
}
static void dump() {
  for (const Finding& f : findings()) printf("      finding E-%d w%d %s %s\n", f.code, f.weight, f.hard ? "HARD" : "soft", f.arg.c_str());
}

static std::vector<std::string> pkgs(int n, const std::vector<std::string>& extra = {}) {
  std::vector<std::string> v;
  for (int i = 0; i < n; i++) v.push_back("com.android.app" + std::to_string(i));
  for (const std::string& e : extra) v.push_back(e);
  return v;
}

static int fresh_boot(bool bootIt = true, const std::vector<std::string>& extraPkgs = {}, int jflags = 0, const char* apk = "v2.apk") {
  reset_state_for_tests();
  ctx() = Ctx();
  char tmp[] = "/tmp/acXXXXXX";
  if (!mkdtemp(tmp)) return 1;
  init(tmp, "", "com.test", absp(std::string(FIX) + apk), 33);
  ctx().extraExecAllow = {"/usr/", "/lib", "/home/claude/acdemo/", "/tmp/t_"};
  ctx().noWorkers = true;
  {  // pin the fixture apk's real cert, like a configured build would
    std::string j = slurp_file(std::string(FIX) + "certs.json");
    size_t k = j.find("\"v2\": \"");
    ctx().certOverride = j.substr(k + 7, 64);
  }
  feed_list(0, slurp_file(std::string(FIX) + "apps_ok.json"), 0);
  feed_list(1, slurp_file(std::string(FIX) + "libs_ok.json"), 0);
  std::vector<std::string> inst = pkgs(60, extraPkgs);
  feed_env(inst, pkgs(5), {}, jflags);
  return bootIt ? boot() : 0;
}

typedef void (*TestFn)();
static int g_totalPass = 0, g_totalFail = 0;
static void isolated(const char* name, TestFn fn) {
  int pfd[2];
  if (pipe(pfd)) return;
  fflush(stdout);
  pid_t p = fork();
  if (p == 0) {
    close(pfd[0]);
    g_pass = g_fail = 0;
    fn();
    int r[2] = {g_pass, g_fail};
    if (write(pfd[1], r, sizeof(r)) < 0) _exit(2);
    fflush(stdout);
    _exit(0);
  }
  close(pfd[1]);
  int r[2] = {0, -1};
  if (read(pfd[0], r, sizeof(r)) < 0) r[1] = -1;
  int st;
  waitpid(p, &st, 0);
  close(pfd[0]);
  if (r[1] < 0) {
    printf("  %-34s CRASHED (status %d)\n", name, st);
    g_totalFail++;
  } else {
    g_totalPass += r[0];
    g_totalFail += r[1];
    printf("  %-34s pass=%-3d fail=%d\n", name, r[0], r[1]);
  }
}

// ---------------------------------------------------------------- tests
static void t_lists() {
  char tmp[] = "/tmp/acXXXXXX";
  if (!mkdtemp(tmp)) return;
  ctx() = Ctx();
  init(tmp, "", "com.test", "", 33);
  std::string ok = slurp_file(std::string(FIX) + "apps_ok.json");
  CHECK(feed_list(0, ok, 0) == 0, "valid signed apps list accepted");
  CHECK(feed_list(0, slurp_file(std::string(FIX) + "apps_tampered.json"), 0) == E101, "edited payload rejected");
  CHECK(feed_list(0, slurp_file(std::string(FIX) + "apps_forged.json"), 0) == E101, "list signed with attacker key rejected (empty block list)");
  CHECK(feed_list(1, ok, 0) == E101, "apps.json can't be served as libs.json");
  CHECK(feed_list(0, slurp_file(std::string(FIX) + "apps_expired.json"), 0) == E101, "expired list rejected");
  CHECK(feed_list(0, slurp_file(std::string(FIX) + "apps_old.json"), 0) == E101, "rollback to older version rejected");
  CHECK(feed_list(0, "", 0) == E100, "empty body = no data");
  CHECK(feed_list(0, "{\"payload\":1}", 0) == E100, "not-our-json (captive portal page) = no data");
  CHECK(feed_list(0, "<html>sign in to wifi</html>", 0) == E100, "html page = no data");
  CHECK(feed_list(0, ok, 100) == 0, "cached copy inside ttl accepted");
  CHECK(feed_list(0, ok, cfg::kCacheTtlSec + 5) == E100, "cached copy past ttl = data error");
  CHECK(ctx().lists[0].block.size() == 2 && ctx().lists[0].warn.size() == 2 && ctx().lists[0].white.size() == 1, "list content parsed");
  init(tmp, "", "com.test", "", 33);  // restart: rollback guard persisted on disk
  CHECK(feed_list(0, slurp_file(std::string(FIX) + "apps_old.json"), 0) == E101, "rollback guard survives restart");
}

static void t_clean_boot() {
  int f = fresh_boot();
  if (f) dump();
  CHECK(f == 0, "clean environment boots without fatal");
  CHECK(score() < 100, "score below ban");
  CHECK(!ctx().certLearning && ctx().measuredCert == [] {
          std::string j = slurp_file(std::string(FIX) + "certs.json");
          size_t k = j.find("\"v2\": \"");
          return j.substr(k + 7, 64);
        }(), "pinned cert matches the measured one");
  CHECK(ac::message().empty(), "no message when nothing fatal");
}

static void t_apps() {
  CHECK(fresh_boot(false, {"catch_.me_.if_.you_.can_"}) == 0, "feed ok");
  CHECK(fatal_code() == E200 && has(E200, "catch_.me_"), "block app -> E-200 with package name");
  CHECK(message().find("delete \"catch_.me_.if_.you_.can_\" to play this game.") != std::string::npos, "block message names the package");

  fresh_boot(false, {"com.evil.cheat.pro"});
  CHECK(fatal_code() == E200, "wildcard block entry matches");

  fresh_boot(false, {"com.topjohnwu.magisk"});
  CHECK(fatal_code() == 0 && has(E210) && score() == cfg::kWarnWeight, "warn app = soft finding only");

  fresh_boot(false, {"com.topjohnwu.magisk", "me.weishu.kernelsu"});
  CHECK(fatal_code() == 0, "two warn apps alone never ban (category cap)");
  feed_env(pkgs(60, {"com.topjohnwu.magisk", "me.weishu.kernelsu"}), pkgs(5, {"com.some.hidden.launcher"}), {}, 0);
  CHECK(has(E202, "launcher:") && fatal_code() != 0, "warn apps + filtered package list -> ban by score");

  fresh_boot(false, {"com.topjohnwu.magisk.stub"});
  CHECK(fatal_code() == 0 && !has(E211) && !has(E210), "white list cancels the keyword heuristic");

  fresh_boot(false, {"io.some.magisk.manager"});
  CHECK(has(E211) && fatal_code() == 0, "keyword heuristic = warn");

  reset_state_for_tests();
  feed_env({}, {}, {}, 0);
  CHECK(fatal_code() == E201, "empty package list = E-201");
  CHECK(message().find("No apps on device. Try again if this an error.") == 0, "E-201 text as specified");

  fresh_boot(false);
  feed_env(pkgs(60), pkgs(5), {"catch_.me_.if_.you_.can_"}, 0);
  CHECK(fatal_code() == E200 && has(E202, "probe:"), "app hidden from list but found by direct probe -> block + discrepancy");

  fresh_boot(false);
  feed_env(pkgs(60), pkgs(5), {}, 1);
  CHECK(has(E203) && fatal_code() == 0, "failed canary = soft");
  feed_env(pkgs(60), pkgs(5), {}, 2);
  CHECK(fatal_code() == E701, "hook framework in java stack = hard");

  fresh_boot(false);
  feed_env(pkgs(5), pkgs(5), {}, 0);
  CHECK(has(E204) && fatal_code() == 0, "suspiciously few packages = soft");
  CHECK(watch_names().size() == 3, "probe names exclude wildcards");
}

static void t_apk() {
  std::string j = slurp_file(std::string(FIX) + "certs.json");
  auto fp = [&](const char* k) { size_t p = j.find(std::string("\"") + k + "\": \""); return j.substr(p + strlen(k) + 5, 64); };
  uint8_t h[32];
  std::string why;
  for (const char* k : {"v1", "v2", "v3"}) {
    CHECK(apk_cert_sha256(absp(std::string(FIX) + k + ".apk"), h, why) && accr::hexenc(h, 32) == fp(k), (std::string(k) + " cert matches independent fingerprint").c_str());
  }
  CHECK(!apk_cert_sha256(absp(std::string(FIX) + "unsigned.apk"), h, why), "unsigned apk has no cert");
  CHECK(!apk_cert_sha256("/nonexistent.apk", h, why), "missing file handled");

  fresh_boot(false, {}, 0, "v2.apk");
  ctx().certOverride = fp("v2");
  check_apk();
  CHECK(!has(E400) && !ctx().certLearning, "correct pinned cert passes");
  fresh_boot(false, {}, 0, "v2.apk");
  ctx().certOverride = fp("v1");  // repackaged: signed by another key
  check_apk();
  CHECK(fatal_code() == E400, "wrong cert -> E-400");
  CHECK(message().find("Detected invalid application signature.") == 0, "E-400 text as specified");
  fresh_boot(false, {}, 0, "unsigned.apk");
  check_apk();
  CHECK(has(E402) && fatal_code() == 0, "unreadable signature = soft");
}

static void load_inject(const char* so) {
  void* h = dlopen(so, RTLD_NOW);
  if (!h) printf("    dlopen %s failed: %s\n", so, dlerror());
}

static void t_inject_unknown() {
  fresh_boot();
  CHECK(fatal_code() == 0, "baseline clean");
  load_inject("/tmp/acinject/libinjected.so");
  run_light();
  if (fatal_code() != E600) dump();
  CHECK(fatal_code() == E600 && has(E600, "libinjected.so"), "lib loaded after start from a non-allowlisted path -> E-600");
}
static void t_inject_frida_name() {
  fresh_boot();
  load_inject("/home/claude/acdemo/tests/fix/libfrida-agent.so");  // allowlisted path, bad name
  run_light();
  CHECK(fatal_code() == E300 && has(E300, "frida"), "frida-named mapping -> E-300");
}
static void t_lib_lists() {
  fresh_boot();
  load_inject("/tmp/acinject/libcheatx.so");
  run_light();
  CHECK(fatal_code() == E300 || fatal_code() == E600, "block-list lib hit");
  CHECK(has(E300, "libcheatx"), "block-list entry named in finding");
  CHECK(message().find("Detected suspicious") == 0, "message");
}
static void t_lib_warn() {
  fresh_boot();
  load_inject("/home/claude/acdemo/tests/fix/libwarnme.so");
  run_light();
  CHECK(has(E301, "libwarnme") && fatal_code() == 0, "warn-list lib = soft finding");
}
static void t_lib_white() {
  fresh_boot();
  load_inject("/tmp/acinject/libwhitelisted_x.so");
  run_light();
  CHECK(fatal_code() == 0 && !has(E600), "white-listed lib ignored even from odd path");
}
static void t_anon_exec() {
  fresh_boot();
  void* m = mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  *(volatile char*)m = 0;
  run_light();
  CHECK(has(E600, "anon-rwx-new") && fatal_code() == 0, "new anonymous rwx page = soft finding");
  void* m2 = mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  (void)m2;
  CHECK(score() >= cfg::kAnonExecWeight, "scored");
}
static void t_threads() {
  fresh_boot();
  pthread_t t;
  pthread_create(&t, nullptr, [](void*) -> void* { pthread_setname_np(pthread_self(), "gum-js-loop"); sleep(3); return nullptr; }, nullptr);
  usleep(100000);
  check_threads();
  CHECK(fatal_code() == E604 && has(E604, "gum-js-loop"), "gum-js-loop thread -> E-604");
}
static void t_threads_glib() {
  fresh_boot();
  pthread_t a, b;
  auto fn1 = [](void*) -> void* { pthread_setname_np(pthread_self(), "gmain"); sleep(3); return nullptr; };
  auto fn2 = [](void*) -> void* { pthread_setname_np(pthread_self(), "gdbus"); sleep(3); return nullptr; };
  pthread_create(&a, nullptr, fn1, nullptr);
  usleep(100000);
  check_threads();
  CHECK(fatal_code() == 0 && has(E604, "glib"), "lone gmain = soft");
  pthread_create(&b, nullptr, fn2, nullptr);
  usleep(100000);
  check_threads();
  CHECK(fatal_code() == E604, "gmain + gdbus -> hard");
}
static void t_tracer() {
  fresh_boot();
  int pfd[2];
  CHECK(pipe(pfd) == 0, "pipe");
  pid_t p = fork();
  if (p == 0) {  // grandchild tries to attach to us? simpler: trace ourselves via TRACEME from a child process
    close(pfd[0]);
    long r = ptrace(PTRACE_TRACEME, 0, 0, 0);
    char ok = r == 0 ? 1 : 0;
    if (ok) {
      check_proc_status();
      ok = (char)(fatal_code() == E603);
    }
    if (write(pfd[1], &ok, 1) < 0) _exit(3);
    _exit(0);
  }
  close(pfd[1]);
  char ok = -1;
  if (read(pfd[0], &ok, 1) < 0) ok = -1;
  int st;
  waitpid(p, &st, WUNTRACED);
  kill(p, SIGKILL);
  waitpid(p, &st, 0);
  if (ok == -1) printf("    (ptrace not permitted here, skipped)\n");
  else CHECK(ok == 1, "TracerPid != 0 -> E-603");
}
static void t_frida_port() {
  fresh_boot();
  int s = socket(AF_INET, SOCK_STREAM, 0);
  int one = 1;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  sockaddr_in a = {};
  a.sin_family = AF_INET;
  a.sin_port = htons(27042);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(s, (sockaddr*)&a, sizeof(a)) || listen(s, 4)) {
    printf("    (cannot bind 27042, skipped)\n");
    return;
  }
  check_frida_port();
  CHECK(fatal_code() == E604 && has(E604, "27042"), "listener on frida port -> E-604");
}
static void t_frida_port_quiet() {
  fresh_boot();
  CHECK(!has(E604), "no listener, no finding (boot already ran the probe)");
}

__attribute__((noinline, used)) static void victim_fn() {
  asm volatile("nop; nop; nop; nop; nop; nop; nop; nop; nop; nop; nop; nop; nop; nop; nop; nop");
}

static void t_hook_prologue() {
  fresh_boot();
  void* fn = dlsym(RTLD_DEFAULT, "access");
  uintptr_t pg = (uintptr_t)fn & ~4095UL;
  unsigned char save[16];
  memcpy(save, fn, 16);
  mprotect((void*)pg, 8192, PROT_READ | PROT_WRITE | PROT_EXEC);
  unsigned char tramp[12] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};  // movabs rax, imm64 ; jmp rax  (what inline hookers write)
  uintptr_t dst = (uintptr_t)&victim_fn;
  memcpy(tramp + 2, &dst, 8);
  memcpy(fn, tramp, 12);
  check_hooks();
  memcpy(fn, save, 16);
  mprotect((void*)pg, 8192, PROT_READ | PROT_EXEC);
  CHECK(fatal_code() == E605 && has(E605, "prologue:access"), "inline hook trampoline in libc prologue -> E-605");
}

static void t_hook_patterns() {
  auto ok = [](uintptr_t a) { return a == 0x1000; };
  uint32_t t1[5] = {0x58000050, 0xD61F0200, 0, 0, 0};            // ldr x16,#8 ; br x16
  uint32_t t2[5] = {0x90000010, 0x91000210, 0xD61F0200, 0, 0};   // adrp x16 ; add ; br x16
  uint32_t t3[5] = {0xD2800010, 0xF2A00010, 0xF2C00010, 0xD61F0200, 0};  // movz/movk x16 ; br x16
  uint32_t n1[5] = {0xA9BF7BFD, 0x910003FD, 0xA90153F3, 0, 0};   // stp x29,x30 ; mov x29,sp ...
  uint32_t n2[5] = {0xD2800808, 0xD4000001, 0xB140041F, 0, 0};   // mov x8,#64 ; svc ; cmn  (syscall stub)
  uint32_t b_in[5] = {0x14000000 | 0x40, 0, 0, 0, 0};            // b +0x100 from pc
  CHECK(hook_a64(t1, 0x5000, ok), "a64 ldr+br trampoline");
  CHECK(hook_a64(t2, 0x5000, ok), "a64 adrp+br trampoline");
  CHECK(hook_a64(t3, 0x5000, ok), "a64 movz+br trampoline");
  CHECK(!hook_a64(n1, 0x5000, ok), "a64 normal prologue clean");
  CHECK(!hook_a64(n2, 0x5000, ok), "a64 syscall stub clean");
  CHECK(!hook_a64(b_in, 0x1000 - 0x100, ok), "a64 b into allowed module clean");
  CHECK(hook_a64(b_in, 0x5000, ok), "a64 b into unknown memory = hook");
  uint8_t x1[16] = {0xFF, 0x25, 0, 0, 0, 0};
  uint8_t x2[16] = {0x55, 0x48, 0x89, 0xE5};
  uint8_t x3[16] = {0xF3, 0x0F, 0x1E, 0xFA, 0xFF, 0x25, 0, 0, 0, 0};
  uint8_t x4[16] = {0xCC};
  uint8_t x5[16] = {0xE9, 0xFB, 0x0F, 0, 0};  // jmp +0xFFB -> 0x1000 from pc 0x0
  CHECK(hook_x64(x1, 0x5000, ok), "x64 jmp [rip]");
  CHECK(!hook_x64(x2, 0x5000, ok), "x64 push rbp clean");
  CHECK(hook_x64(x3, 0x5000, ok), "x64 endbr64 + jmp [rip]");
  CHECK(hook_x64(x4, 0x5000, ok), "x64 int3");
  CHECK(!hook_x64(x5, 0, ok), "x64 jmp into allowed module clean");
  CHECK(hook_x64(x5, 0x9000, ok), "x64 jmp into unknown memory");
}

static void* g_gotSlot = nullptr;
static void t_hook_got() {
  fresh_boot();
  // find our own GOT slot for fopen (resolved at startup thanks to -z now)
  struct A { void** slot; } a = {nullptr};
  dl_iterate_phdr(
      [](struct dl_phdr_info* info, size_t, void* d) -> int {
        A* a = (A*)d;
        if (info->dlpi_name && info->dlpi_name[0]) return 0;  // main exe only
        const ElfW(Dyn)* dyn = nullptr;
        for (int i = 0; i < info->dlpi_phnum; i++)
          if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) dyn = (const ElfW(Dyn)*)(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
        uintptr_t str = 0, sym = 0, rela = 0, jmp = 0;
        size_t rsz = 0, jsz = 0;
        for (; dyn && dyn->d_tag != DT_NULL; dyn++) {
          uintptr_t v = dyn->d_un.d_ptr < info->dlpi_addr ? dyn->d_un.d_ptr + info->dlpi_addr : dyn->d_un.d_ptr;
          if (dyn->d_tag == DT_STRTAB) str = v; else if (dyn->d_tag == DT_SYMTAB) sym = v; else if (dyn->d_tag == DT_RELA) rela = v;
          else if (dyn->d_tag == DT_RELASZ) rsz = dyn->d_un.d_val; else if (dyn->d_tag == DT_JMPREL) jmp = v; else if (dyn->d_tag == DT_PLTRELSZ) jsz = dyn->d_un.d_val;
        }
        for (int pass = 0; pass < 2; pass++) {
          uintptr_t tab = pass ? jmp : rela;
          size_t sz = pass ? jsz : rsz;
          for (size_t o = 0; tab && o + sizeof(ElfW(Rela)) <= sz; o += sizeof(ElfW(Rela))) {
            const ElfW(Rela)* r = (const ElfW(Rela)*)(tab + o);
            const ElfW(Sym)* s = (const ElfW(Sym)*)sym + ELF64_R_SYM(r->r_info);
            if (!strcmp((const char*)str + s->st_name, "fopen")) {
              a->slot = (void**)(info->dlpi_addr + r->r_offset);
              return 1;
            }
          }
        }
        return 1;
      },
      &a);
  if (!a.slot) {
    printf("    (no fopen GOT slot in test exe, skipped)\n");
    return;
  }
  void* h = dlopen("/home/claude/acdemo/tests/fix/libgotfake.so", RTLD_NOW);
  void* fake = h ? dlsym(h, "fake_fopen") : nullptr;
  CHECK(fake != nullptr, "fake hook lib loaded");
  run_light();
  bool cleanBefore = !has(E605, "got:");
  CHECK(cleanBefore, "GOT clean before the hook");
  (void)g_gotSlot;
  uintptr_t pg = (uintptr_t)a.slot & ~4095UL;
  mprotect((void*)pg, 4096, PROT_READ | PROT_WRITE);
  *a.slot = fake;
  check_hooks();
  if (fatal_code() != E605) { dump(); printf("    slot=%p val=%p fake=%p\n", (void*)a.slot, *a.slot, fake); }
  CHECK(fatal_code() == E605 && has(E605, "got:fopen"), "PLT/GOT redirected to foreign module -> E-605");
}

static void t_integrity() {
  fresh_boot();
  CHECK(!ctx().segs.empty(), "own text segment discovered");
  check_integrity(true);
  CHECK(fatal_code() == 0, "text matches disk at boot");
  uintptr_t pg = (uintptr_t)&victim_fn & ~4095UL;
  mprotect((void*)pg, 4096, PROT_READ | PROT_WRITE | PROT_EXEC);
  ((volatile unsigned char*)&victim_fn)[3] = 0x90 ^ 0x41;  // patch a byte of our own code
  check_maps(false);
  CHECK(has(E601, "perm"), "rwx on own text -> E-601 (perm)");
  mprotect((void*)pg, 4096, PROT_READ | PROT_EXEC);
  reset_state_for_tests();
  check_integrity(true);
  CHECK(fatal_code() == E601 && has(E601, "text"), "patched byte caught by memory-vs-disk compare -> E-601");
  CHECK(message().find("Detected modified game files.") == 0, "text");
}

static void t_game_seg() {
  void* h = dlopen("/home/claude/acdemo/tests/fix/libGame.so", RTLD_NOW);
  CHECK(h != nullptr, "stub libGame loaded");
  fresh_boot();
  bool found = false;
  for (const Seg& s : ctx().segs)
    if (s.tag == "game") found = true;
  CHECK(found, "libGame text discovered via RTLD_NOLOAD + JNI_OnLoad");
  void* a = dlsym(h, "JNI_OnLoad");
  uintptr_t pg = (uintptr_t)a & ~4095UL;
  mprotect((void*)pg, 4096, PROT_READ | PROT_WRITE | PROT_EXEC);
  ((volatile unsigned char*)a)[1] ^= 0x55;
  mprotect((void*)pg, 4096, PROT_READ | PROT_EXEC);
  check_integrity(true);
  CHECK(fatal_code() == E601 && has(E601, "game"), "patch in libGame text -> E-601");
}

static void t_time() {
  CHECK(!speed_drift(1000, 1000), "equal clocks");
  CHECK(!speed_drift(1040, 1000), "jitter inside tolerance");
  CHECK(speed_drift(2000, 1000), "2x speedhack");
  CHECK(speed_drift(500, 1000), "0.5x slowdown");
  CHECK(speed_drift(60000, 59000), "long window proportional tolerance still catches 1s");
  fresh_boot();
  check_time();
  usleep(300000);
  check_time();
  CHECK(!has(E606), "real clocks agree");
}

static void t_honey() {
  fresh_boot();
  const AcApi* api = test_api();
  static volatile int32_t decoy = 100;
  api->honey(0, &decoy, 100);
  run_light();
  CHECK(fatal_code() == 0, "decoy untouched");
  decoy = 999999;  // what a memory editor does
  run_light();
  CHECK(fatal_code() == E602, "decoy changed from outside -> E-602");
  CHECK(message().find("Detected an write attempt. Access not granted.") == 0, "text as specified");
}

static int g_verifyResult = 0;
static void t_verify_cb() {
  fresh_boot();
  const AcApi* api = test_api();
  api->set_verify([]() -> int { return g_verifyResult; });
  run_light();
  CHECK(fatal_code() == 0, "verifier ok");
  g_verifyResult = 1;
  run_light();
  CHECK(fatal_code() == E500, "game-side verifier tamper -> E-500");
  fresh_boot();
  test_api()->report(500, "coins");
  CHECK(fatal_code() == E500, "game report -> E-500");
}

static void t_api_coupling() {
  const AcApi* api = test_api();
  CHECK(api->status() == E503, "not booted yet");
  uint32_t kpre = api->key(7);
  fresh_boot();
  CHECK(api->status() == 0, "booted ok");
  uint32_t k1 = api->key(7), k1b = api->key(7), k2 = api->key(8);
  CHECK(k1 == k1b && k1 != k2 && k1 != kpre, "key stable per slot, differs per slot and before boot");
  uint64_t t1 = api->token(1, 100), t2 = api->token(1, 100);
  CHECK(t1 != t2, "tokens never repeat");
  report(E603, 100, true, C_INJ, "x");
  uint32_t k3 = api->key(7);
  CHECK(k3 != k1, "fatal poisons the coupling key (game values turn to garbage)");
  CHECK(api->status() == E603, "status shows the fatal");
}

static void t_deferred_math() {
  fresh_boot();
  report(E603, 100, true, C_INJ, "x");
  CHECK(poll() == E603, "test mode: visible at once");
}

static void t_workers() {
  fresh_boot();
  ctx().noWorkers = false;
  start_workers();
  uint64_t a0 = test_beat_a(), b0 = test_beat_b();
  usleep(2500000);
  CHECK(test_beat_a() > a0 + 5 && test_beat_b() > b0 + 1, "both workers beat");
  test_set_stale(1500);
  test_freeze_worker_a(true);  // simulate SIGSTOP / pthread_kill on the AC thread
  usleep(4500000);
  CHECK(fatal_code() == E502 && has(E502, "worker"), "frozen AC worker noticed by the watchdog -> E-502");
  // and the game loop sees it as well
  reset_state_for_tests();
  const AcApi* api = test_api();
  for (int i = 0; i < 30; i++) {
    api->tick();
    usleep(100000);
  }
  CHECK(has(E502), "game-side tick also notices dead AC");
  test_freeze_worker_a(false);
}

static void t_paths() {
  fresh_boot(false);
  ctx().appDir = "/data/app/~~x/com.test-y/";
  CHECK(path_allowed_exec("/system/lib64/libc.so"), "system lib ok");
  CHECK(path_allowed_exec("/apex/com.android.runtime/lib64/bionic/libc.so"), "apex lib ok");
  CHECK(path_allowed_exec("/data/app/~~x/com.test-y/lib/arm64/libGame.so"), "own lib dir ok");
  CHECK(path_allowed_exec("/data/app/~~x/com.test-y/base.apk"), "own apk (extractNativeLibs=false) ok");
  CHECK(!path_allowed_exec("/data/app/~~z/com.other-q/lib/arm64/libx.so"), "other app's lib not ok");
  CHECK(!path_allowed_exec("/data/local/tmp/re.frida.server/frida-agent-64.so"), "tmp dir not ok");
  CHECK(!path_allowed_exec("/memfd:frida-agent (deleted)"), "memfd w/o jit name not ok");
  CHECK(path_allowed_exec("/memfd:jit-cache (deleted)"), "jit cache ok");
  CHECK(path_allowed_exec("/data/app/~~q/com.google.android.webview-1/lib/arm64/libwebviewchromium.so"), "webview ok");
  CHECK(!path_allowed_exec(""), "empty path not ok");
}

static void t_messages() {
  CHECK(message_for(E100, "").find("Get data error. Check your internet connection or try again later.") == 0, "E-100 text");
  CHECK(message_for(E501, "").find("AC not loaded.") == 0, "E-501 text");
  CHECK(message_for(E200, "p.k.g").find("Detected suspicious app, delete \"p.k.g\" to play this game.\n\nE-200") == 0, "E-200 text + code");
}

static void t_env_native() {
  fresh_boot(false);
  check_env_native();
  CHECK(fatal_code() == 0, "native env probes run without fatal on a plain box");
}

// interposition: run as `LD_PRELOAD=libpre.so t_ac --interpose`
static int interpose_child() {
  fresh_boot();
  return (fatal_code() == E605 && has(E605, "interpose:")) ? 0 : 1;
}

int main(int argc, char** argv) {
  if (argc > 1 && !strcmp(argv[1], "--interpose")) return interpose_child();
  printf("host tests\n");
  isolated("signed lists", t_lists);
  isolated("clean boot", t_clean_boot);
  isolated("apps / env / scoring", t_apps);
  isolated("apk signer cert v1/v2/v3", t_apk);
  isolated("inject: unknown path", t_inject_unknown);
  isolated("inject: frida name", t_inject_frida_name);
  isolated("inject: block-list lib", t_lib_lists);
  isolated("inject: warn-list lib", t_lib_warn);
  isolated("inject: white-listed lib", t_lib_white);
  isolated("anonymous rwx", t_anon_exec);
  isolated("frida thread", t_threads);
  isolated("glib threads", t_threads_glib);
  isolated("tracer pid", t_tracer);
  isolated("frida port", t_frida_port);
  isolated("frida port quiet", t_frida_port_quiet);
  isolated("hook: prologue", t_hook_prologue);
  isolated("hook: patterns", t_hook_patterns);
  isolated("hook: got", t_hook_got);
  isolated("integrity: own text", t_integrity);
  isolated("integrity: libGame", t_game_seg);
  isolated("time / speedhack", t_time);
  isolated("honeypot", t_honey);
  isolated("game verifier", t_verify_cb);
  isolated("api coupling", t_api_coupling);
  isolated("fatal visibility", t_deferred_math);
  isolated("path allowlist", t_paths);
  isolated("messages", t_messages);
  isolated("native env probes", t_env_native);
  isolated("workers + watchdog", t_workers);
  {
    std::string cmd = std::string("LD_PRELOAD=/tmp/acinject/libpre.so ") + argv[0] + " --interpose";
    int r = system(cmd.c_str());
    bool ok = r == 0;
    printf("  %-34s %s\n", "hook: LD_PRELOAD interpose", ok ? "pass" : "FAIL");
    ok ? g_totalPass++ : g_totalFail++;
  }
  printf("TOTAL pass=%d fail=%d\n", g_totalPass, g_totalFail);
  return g_totalFail != 0;
}
