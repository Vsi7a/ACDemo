// ac_core.cpp - state, scoring, list verification, scheduler, and the small API libGame binds to.
#include <pthread.h>
#include <stdio.h>
#include <sys/prctl.h>

#include <algorithm>

#include "ac_crypto.h"
#include "ac_internal.h"
#include "ac_json.h"
#include "ac_keys.h"

#ifdef __ANDROID__
#include <android/log.h>
#endif

namespace ac {

// jflags bits shared with AcEnv.java
enum { JF_CANARY = 1, JF_HOOKSTACK = 2, JF_DEBUGGABLE = 4, JF_DEBUGGER = 8, JF_XPOSED = 16 };

static Ctx g_ctx;
Ctx& ctx() { return g_ctx; }

static void ACLOG(const char* fmt, const std::string& a, const std::string& b = std::string()) {
  if (!cfg::kDebugOverlay) return;
#ifdef __ANDROID__
  __android_log_print(ANDROID_LOG_INFO, "acdemo", fmt, a.c_str(), b.c_str());
#elif defined(AC_HOST_TEST)
  if (getenv("AC_VERBOSE")) {
    fprintf(stderr, "[ac] ");
    fprintf(stderr, fmt, a.c_str(), b.c_str());
    fprintf(stderr, "\n");
  }
#else
  (void)fmt; (void)a; (void)b;
#endif
}

// ------------------------------------------------------------------ findings + scoring
static pthread_mutex_t g_mtx = PTHREAD_MUTEX_INITIALIZER;
static std::vector<Finding> g_findings;
static std::set<std::string> g_seen;
static int g_soft[C_N];
static int g_hard = 0;
static int g_score = 0;
static std::atomic<int> g_fatal(0);
static std::string g_fatalArg;
static std::atomic<int64_t> g_visibleAt(0);

static void recompute_locked() {
  static const int caps[C_N] = {cfg::kCapApps, cfg::kCapLibs, cfg::kCapEnv, cfg::kCapInj, cfg::kCapOdd};
  int s = g_hard * 100;
  for (int i = 0; i < C_N; i++) s += std::min(caps[i], g_soft[i]);
  g_score = s;
}

void report(int code, int weight, bool hard, int cat, const std::string& arg) {
  pthread_mutex_lock(&g_mtx);
  if (g_seen.insert(std::to_string(code) + "|" + arg).second) {
    g_findings.push_back(Finding{code, weight, cat, hard, arg});
    if (hard) g_hard++;
    else g_soft[cat] += weight;
    recompute_locked();
    ACLOG("finding E-%s %s", std::to_string(code), arg);
    if (g_fatal.load() == 0 && (hard || g_score >= cfg::kBanScore)) {
      int delay = cfg::kTestMode ? 0 : acsys::rnd_range(cfg::kDeferMinMs, cfg::kDeferMaxMs);
      g_fatalArg = arg;
      g_visibleAt.store(acsys::mono_ms() + delay);
      g_fatal.store(code);
      ACLOG("FATAL E-%s %s", std::to_string(code), arg);
    }
  }
  pthread_mutex_unlock(&g_mtx);
}

int fatal_code() { return g_fatal.load(); }
int score() { return g_score; }
std::vector<Finding> findings() {
  pthread_mutex_lock(&g_mtx);
  std::vector<Finding> r = g_findings;
  pthread_mutex_unlock(&g_mtx);
  return r;
}

void reset_state_for_tests() {
  pthread_mutex_lock(&g_mtx);
  g_findings.clear();
  g_seen.clear();
  memset(g_soft, 0, sizeof(g_soft));
  g_hard = g_score = 0;
  g_fatal.store(0);
  g_fatalArg.clear();
  g_visibleAt.store(0);
  pthread_mutex_unlock(&g_mtx);
}

int poll() {
  int c = g_fatal.load();
  if (c && acsys::mono_ms() >= g_visibleAt.load()) return c;
  return 0;
}

static std::string shown_code(int code) {
  if (cfg::kTestMode) return "E-" + std::to_string(code);
  uint8_t in[24], h[32];  // deferred mode: opaque wrapper, only the owner can map it back (sha256(secret|code))
  memcpy(in, ctx().secret, 16);
  memcpy(in + 16, &code, 4);
  accr::sha256(in, 20, h);
  return "X-" + accr::hexenc(h, 3);
}

std::string message_for(int code, const std::string& arg) {
  std::string m;
  switch (code) {
    case E100: case E101: m = AS("Get data error. Check your internet connection or try again later."); break;
    case E200: m = AS("Detected suspicious app, delete \"") + arg + AS("\" to play this game."); break;
    case E201: m = AS("No apps on device. Try again if this an error."); break;
    case E300: m = AS("Detected suspicious library, remove \"") + arg + AS("\" to play this game."); break;
    case E400: m = AS("Detected invalid application signature."); break;
    case E500: case E602: m = AS("Detected an write attempt. Access not granted."); break;
    case E501: m = AS("AC not loaded."); break;
    case E502: m = AS("Anti-cheat stopped responding."); break;
    case E503: m = AS("Anti-cheat is not initialized."); break;
    case E600: m = AS("Detected code injection."); break;
    case E601: m = AS("Detected modified game files."); break;
    case E603: m = AS("Detected debugger."); break;
    case E604: m = AS("Detected instrumentation framework."); break;
    case E605: m = AS("Detected function hooking."); break;
    case E606: m = AS("Detected time manipulation."); break;
    case E700: m = AS("Emulator is not supported."); break;
    case E701: m = AS("Detected hooking framework."); break;
    default: m = AS("Integrity check failed."); break;
  }
  return m + "\n\n" + shown_code(code);
}

std::string message() {
  int c = poll();
  return c ? message_for(c, g_fatalArg) : std::string();
}

// ------------------------------------------------------------------ persisted rollback guard
static std::string ver_path() { return ctx().filesDir + "/.acv"; }

static void load_minver() {
  Ctx& c = ctx();
  std::string t;
  if (!acsys::slurp(ver_path().c_str(), t, 256)) return;
  long long a = 0, b = 0;
  if (sscanf(t.c_str(), "%lld %lld", &a, &b) == 2) {
    c.minVer[0] = a;
    c.minVer[1] = b;
  }
}

static void store_minver() {
  Ctx& c = ctx();
  FILE* f = fopen(ver_path().c_str(), "w");
  if (!f) return;
  fprintf(f, "%lld %lld\n", (long long)c.minVer[0], (long long)c.minVer[1]);
  fclose(f);
}

// ------------------------------------------------------------------ init / lists / env
int init(const std::string& filesDir, const std::string& libDir, const std::string& pkg, const std::string& apkJava, int sdk) {
  Ctx& c = ctx();
  c.filesDir = filesDir;
  c.libDir = libDir;
  c.pkg = pkg;
  c.apkJava = apkJava;
  c.sdk = sdk;
  size_t k = apkJava.rfind('/');
  if (k != std::string::npos) c.appDir = apkJava.substr(0, k + 1);
  if (!accr::hexdec(AC_S(AC_SECRET_HEX).c(), c.secret, 16)) memset(c.secret, 0x5a, 16);
  load_minver();
  c.inited = true;
  return 0;
}

static void eval_apps();

int feed_list(int kind, const std::string& envText, int ageSec) {
  Ctx& c = ctx();
  if (kind < 0 || kind > 1) return E101;
  if (envText.empty()) return E100;
  std::string b64p, b64s;
  if (!acj::get_str(envText, "payload", b64p) || !acj::get_str(envText, "sig", b64s)) return E100;  // not our json at all: captive portal / error page = "no data"
  std::vector<uint8_t> pb, sg;
  if (!accr::b64dec(b64p, pb) || !accr::b64dec(b64s, sg) || sg.size() != 64) return E101;
  uint8_t pk[32];
  if (!accr::hexdec(AC_S(AC_PUBKEY_HEX).c(), pk, 32)) return E101;
  if (!accr::ed25519_verify(sg.data(), pb.data(), pb.size(), pk)) return E101;

  std::string pay((const char*)pb.data(), pb.size()), t;
  int64_t ver = 0, exp = 0;
  if (!acj::get_str(pay, "t", t) || t != (kind == 0 ? AS("apps") : AS("libs"))) return E101;  // an apps.json can't stand in for libs.json
  if (!acj::get_int(pay, "ver", ver) || !acj::get_int(pay, "exp", exp)) return E101;
  if (exp < acsys::real_s()) return E101;
  if (ver < c.minVer[kind]) return E101;
  if (ageSec > cfg::kCacheTtlSec) return E100;

  Lists L;
  acj::get_arr(pay, "warn", L.warn);
  acj::get_arr(pay, "block", L.block);
  acj::get_arr(pay, "white", L.white);
  L.loaded = true;
  L.ver = ver;
  L.exp = exp;
  c.lists[kind] = L;
  c.listAtMs[kind] = acsys::mono_ms() - (int64_t)ageSec * 1000;
  if (ageSec == 0 && ver > c.minVer[kind]) {
    c.minVer[kind] = ver;
    store_minver();
  }
  if (kind == 0) eval_apps();
  return 0;
}

std::vector<std::string> watch_names() {
  std::vector<std::string> r;
  const Lists& L = ctx().lists[0];
  for (const std::string& s : L.block)
    if (!s.empty() && s[s.size() - 1] != '*') r.push_back(s);
  for (const std::string& s : L.warn)
    if (!s.empty() && s[s.size() - 1] != '*') r.push_back(s);
  return r;
}

static bool listed(const std::vector<std::string>& v, const std::string& name) {
  for (const std::string& p : v)
    if (match_entry(name, p)) return true;
  return false;
}

static void eval_apps() {
  Ctx& c = ctx();
  if (!c.env.fed || !c.lists[0].loaded) return;
  const Lists& L = c.lists[0];
  const Env& e = c.env;

  if (e.installed.empty()) report(E201, 100, true, C_ENV, "");  // a real device always has packages. a hide module returning nothing does not.

  std::set<std::string> inst(e.installed.begin(), e.installed.end());
  std::set<std::string> all = inst;
  all.insert(e.probed.begin(), e.probed.end());
  const std::vector<std::string> kws = {AS("magisk"), AS("kernelsu"), AS("apatch"), AS("lsposed"), AS("xposed"), AS("frida"),
                                        AS("gameguardian"), AS("luckypatcher"), AS("cheatengine"), AS("hidemyapplist"), AS("vmos"),
                                        AS("gamehack"), AS("gamekiller")};
  for (const std::string& pkg : all) {
    if (listed(L.white, pkg)) continue;
    if (listed(L.block, pkg)) {
      report(E200, 100, true, C_APPS, pkg);
      continue;
    }
    if (listed(L.warn, pkg)) {
      report(E210, cfg::kWarnWeight, false, C_APPS, pkg);
      continue;
    }
    for (const std::string& k : kws)
      if (lower_contains(pkg, k)) {
        report(E211, cfg::kKeywordWeight, false, C_APPS, pkg);
        break;
      }
  }

  // somebody is filtering the package list: launcher apps / probed names that "aren't installed", failed canaries
  int diffs = 0;
  for (const std::string& l : e.launcher)
    if (!inst.count(l) && diffs++ < 3) report(E202, cfg::kHideDiffWeight, false, C_ENV, "launcher:" + l);
  for (const std::string& p : e.probed)
    if (!inst.count(p) && diffs++ < 3) report(E202, cfg::kHideDiffWeight, false, C_ENV, "probe:" + p);
  if (e.jflags & JF_CANARY) report(E203, cfg::kHideDiffWeight, false, C_ENV, "canary");
  if (!e.installed.empty() && (int)e.installed.size() < cfg::kMinPackages) report(E204, 20, false, C_ENV, "count");

  if (e.jflags & (JF_HOOKSTACK | JF_XPOSED)) report(E701, 100, true, C_INJ, "java");
  if (e.jflags & JF_DEBUGGER) report(E603, 100, true, C_INJ, "jdwp");
  if (e.jflags & JF_DEBUGGABLE) report(E607, cfg::kPropWeight, false, C_ENV, "debuggable-apk");
}

int feed_env(const std::vector<std::string>& installed, const std::vector<std::string>& launcher,
             const std::vector<std::string>& probed, int jflags) {
  Env& e = ctx().env;
  e.installed = installed;
  e.launcher = launcher;
  e.probed = probed;
  e.jflags = jflags;
  e.fed = true;
  eval_apps();
  return 0;
}

// ------------------------------------------------------------------ light / heavy passes
static pthread_mutex_t g_runMtx = PTHREAD_MUTEX_INITIALIZER;
static std::atomic<int64_t> g_lastLight(0);

struct Honey {
  volatile int32_t* addr;
  int32_t expected;
};
static Honey g_honey[8];
static int (*g_verify)(void) = nullptr;

static void run_verifiers() {
  for (int i = 0; i < 8; i++) {
    if (!g_honey[i].addr) continue;
    if (*g_honey[i].addr != g_honey[i].expected) report(E602, 100, true, C_INJ, "honey" + std::to_string(i));
  }
  if (g_verify && g_verify()) report(E500, 100, true, C_INJ, "verify");
}

static void check_lists_fresh() {
  Ctx& c = ctx();
  int64_t now = acsys::mono_ms();
  for (int k = 0; k < 2; k++) {
    if (!c.lists[k].loaded) {
      report(E100, 100, true, C_ENV, "list" + std::to_string(k));
      continue;
    }
    if (now - c.listAtMs[k] > (int64_t)cfg::kCacheTtlSec * 1000) report(E100, 100, true, C_ENV, "stale" + std::to_string(k));
    if (c.lists[k].exp < acsys::real_s()) report(E101, 100, true, C_ENV, "expired" + std::to_string(k));
  }
}

void run_light() {
  if (pthread_mutex_trylock(&g_runMtx)) return;
  check_proc_status();
  check_threads();
  check_maps(false);
  check_hooks();
  check_integrity(false);
  check_time();
  run_verifiers();
  g_lastLight.store(acsys::mono_ms());
  pthread_mutex_unlock(&g_runMtx);
}

void run_heavy() {
  if (pthread_mutex_trylock(&g_runMtx)) return;
  check_apk();
  check_env_native();
  check_frida_port();
  check_integrity(true);
  check_lists_fresh();
  eval_apps();
  pthread_mutex_unlock(&g_runMtx);
}

// ------------------------------------------------------------------ boot
int boot() {
  Ctx& c = ctx();
  if (!c.inited) return E503;
  check_apk();  // first, so the measured cert is available even when the boot fails later (lists, network)
  if (!c.lists[0].loaded || !c.lists[1].loaded) {
    report(E100, 100, true, C_ENV, "boot-lists");
    return fatal_code();
  }
  if (!c.env.fed) {
    report(E503, 100, true, C_ENV, "boot-env");
    return fatal_code();
  }
  pthread_mutex_lock(&g_runMtx);
  discover_segments();
  check_maps(true);
  check_proc_status();
  check_threads();
  check_hooks();
  check_env_native();
  check_integrity(true);
  check_frida_port();
  check_time();
  eval_apps();
  pthread_mutex_unlock(&g_runMtx);
  c.booted = true;
  if (!c.noWorkers) start_workers();
  return fatal_code();
}

// ------------------------------------------------------------------ workers: A does the work, B watches A (and covers for it)
static std::atomic<uint64_t> g_hbA(0), g_hbB(0);
static std::atomic<int> g_started(0);
static int g_staleMs = cfg::kHeartbeatStaleMs;
#ifdef AC_HOST_TEST
static std::atomic<bool> g_freezeA(false);
#endif

static void maybe_kill(int64_t now) {
#ifndef AC_HOST_TEST
  int c = g_fatal.load();
  if (c && now >= g_visibleAt.load() + cfg::kHardKillMs) acsys::kill_self();  // dialog was shown, still alive -> somebody removed the exit button
#else
  (void)now;
#endif
}

static void* worker_a(void*) {
  prctl(PR_SET_NAME, (unsigned long)(const char*)AC_S("FinalizerDaemon"), 0, 0, 0);
  int64_t now = acsys::mono_ms(), prev = now;
  int64_t nl = now + acsys::rnd_range(cfg::kLightMinMs, cfg::kLightMaxMs);
  int64_t nh = now + acsys::rnd_range(cfg::kHeavyMinMs, cfg::kHeavyMaxMs);
  uint64_t lastB = g_hbB.load();
  int64_t lastBAt = now;
  for (;;) {
    acsys::sleep_ms(200);
#ifdef AC_HOST_TEST
    if (g_freezeA.load()) continue;
#endif
    g_hbA.fetch_add(1);
    now = acsys::mono_ms();
    if (now - prev > 3000) lastBAt = now;  // we were suspended (app frozen / doze), don't blame the peer
    prev = now;
    uint64_t b = g_hbB.load();
    if (b != lastB) {
      lastB = b;
      lastBAt = now;
    } else if (now - lastBAt > g_staleMs) {
      report(E502, 100, true, C_INJ, "watchdog");
      lastBAt = now;
    }
    maybe_kill(now);
    if (now >= nl) {
      run_light();
      nl = acsys::mono_ms() + acsys::rnd_range(cfg::kLightMinMs, cfg::kLightMaxMs);
    }
    if (now >= nh) {
      run_heavy();
      nh = acsys::mono_ms() + acsys::rnd_range(cfg::kHeavyMinMs, cfg::kHeavyMaxMs);
    }
  }
  return nullptr;
}

static void* worker_b(void*) {
  prctl(PR_SET_NAME, (unsigned long)(const char*)AC_S("HeapTaskDaemon"), 0, 0, 0);
  int64_t now = acsys::mono_ms(), prev = now;
  uint64_t lastA = g_hbA.load();
  int64_t lastAAt = now, lastCover = now;
  for (;;) {
    acsys::sleep_ms(900 + acsys::rnd_range(0, 400));
    g_hbB.fetch_add(1);
    now = acsys::mono_ms();
    if (now - prev > 5000) lastAAt = now;
    prev = now;
    uint64_t a = g_hbA.load();
    if (a != lastA) {
      lastA = a;
      lastAAt = now;
    } else if (now - lastAAt > g_staleMs) {
      report(E502, 100, true, C_INJ, "worker");
      lastAAt = now;
    }
    if (now - lastAAt > g_staleMs / 3 && now - lastCover > 8000) {  // worker A looks dead: keep checking ourselves
      run_light();
      lastCover = now;
    }
    maybe_kill(now);
  }
  return nullptr;
}

void start_workers() {
  if (g_started.exchange(1)) return;
  pthread_attr_t at;
  pthread_attr_init(&at);
  pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
  pthread_t t;
  pthread_create(&t, &at, worker_a, nullptr);
  pthread_create(&t, &at, worker_b, nullptr);
  pthread_attr_destroy(&at);
}

// ------------------------------------------------------------------ api for libGame
static std::atomic<uint64_t> g_gameBeat(0), g_tokenCtr(0);
static std::atomic<bool> g_bound(false);

static uint32_t poison() {
  int c = g_fatal.load();  // silent: even a not-yet-visible (deferred) fatal scrambles every coupled value right away
  if (c) return 0xC0DE0000u ^ (uint32_t)c;
  if (!ctx().booted) return 0xB00B5u;
  return 0;
}

static uint32_t api_status() { return ctx().booted ? (uint32_t)poll() : (uint32_t)E503; }

static uint32_t api_key(uint32_t slot) {
  uint8_t in[24], h[32];
  memcpy(in, ctx().secret, 16);
  memcpy(in + 16, &slot, 4);
  uint32_t p = poison();
  memcpy(in + 20, &p, 4);
  accr::sha256(in, 24, h);
  uint32_t k;
  memcpy(&k, h, 4);
  return k;
}

static uint64_t api_token(uint32_t action, uint64_t value) {
  int64_t now = acsys::mono_ms();
  if (ctx().booted) {
    run_verifiers();  // honeypots + game-side verifier: cheap, so NOT rate limited. a valuable action never goes through unchecked.
    if (now - g_lastLight.load() >= cfg::kEventMinGapMs) run_light();  // full light pass, rate limited
  }
  uint8_t in[48], h[32];
  memcpy(in, ctx().secret, 16);
  memcpy(in + 16, &action, 4);
  memcpy(in + 20, &value, 8);
  uint64_t ctr = g_tokenCtr.fetch_add(1);
  memcpy(in + 28, &ctr, 8);
  uint32_t p = poison();
  memcpy(in + 36, &p, 4);
  accr::sha256(in, 40, h);
  uint64_t t;
  memcpy(&t, h, 8);
  return t;
}

static void api_tick() {  // called from the game loop, ~30 Hz
  static uint64_t lastA = 0;
  static int64_t lastAAt = 0, prev = 0;
  int64_t now = acsys::mono_ms();
  g_gameBeat.fetch_add(1);
  if (!ctx().booted) return;
  if (!lastAAt || now - prev > 3000) lastAAt = now;  // first call or we were frozen
  prev = now;
  uint64_t a = g_hbA.load();
  if (a != lastA) {
    lastA = a;
    lastAAt = now;
  } else if (now - lastAAt > g_staleMs) {
    report(E502, 100, true, C_INJ, "game-sees-dead-ac");
    lastAAt = now;
  }
  static int64_t lastVerify = 0;
  if (now - lastVerify >= 250) {  // honeypots + SecInt verify are a few loads: cheap enough to run 4x/s from the game thread
    lastVerify = now;
    run_verifiers();
  }
  if (now - g_lastLight.load() > 3 * cfg::kLightMaxMs) run_light();  // second tick source, independent of AC's own threads
}

static void api_report(uint32_t code, const char* arg) {
  if (code == E500 || code == E602) report((int)code, 100, true, C_INJ, arg ? arg : "");
}

static void api_set_verify(int (*fn)(void)) { g_verify = fn; }

static void api_honey(uint32_t idx, volatile int32_t* addr, int32_t expected) {
  if (idx >= 8) return;
  g_honey[idx].expected = expected;
  g_honey[idx].addr = addr;
}

static uint64_t api_beat() { return g_hbA.load(); }

static const AcApi g_api = {AC_API_MAGIC, sizeof(AcApi), api_status, api_key, api_token, api_tick, api_report, api_set_verify, api_honey, api_beat};

// ------------------------------------------------------------------ overlay text
std::string debug_text() {
  Ctx& c = ctx();
  std::string s = "score " + std::to_string(g_score) + "/" + std::to_string(cfg::kBanScore) + "  fatal " +
                  (g_fatal.load() ? "E-" + std::to_string(g_fatal.load()) : std::string("none")) + (cfg::kTestMode ? "  [test mode]" : "  [deferred]") + "\n";
  s += "lists apps v" + std::to_string(c.lists[0].ver) + " libs v" + std::to_string(c.lists[1].ver) + "  pkgs " + std::to_string(c.env.installed.size()) + "\n";
  if (c.certLearning) s += "LEARNING: apk cert sha256\n" + c.measuredCert + "\n";
  else if (!c.measuredCert.empty()) s += "cert " + c.measuredCert + "\n";
  for (const Finding& f : findings())
    s += std::string(f.hard ? "! " : "~ ") + "E-" + std::to_string(f.code) + " w" + std::to_string(f.weight) + " " + f.arg + "\n";
  return s;
}

#ifdef AC_HOST_TEST
void test_set_stale(int ms) { g_staleMs = ms; }
void test_freeze_worker_a(bool f) { g_freezeA.store(f); }
uint64_t test_beat_a() { return g_hbA.load(); }
uint64_t test_beat_b() { return g_hbB.load(); }
const AcApi* test_api() { return &g_api; }
#endif

}  // namespace ac

extern "C" const AcApi* AC_Bind(uint32_t nonce) {
  (void)nonce;
  ac::g_bound.store(true);
  return &ac::g_api;
}
