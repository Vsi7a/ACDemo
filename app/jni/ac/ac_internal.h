// ac_internal.h - shared types between ac_core / ac_checks / ac_apk (and the host tests)
#pragma once
#include <stdint.h>

#include <atomic>
#include <set>
#include <string>
#include <vector>

#include "ac_api.h"
#include "ac_config.h"
#include "ac_str.h"
#include "ac_sys.h"

#define AS(lit) std::string(AC_S(lit).c())

namespace ac {

enum Code {
  E_NONE = 0,
  E100 = 100, E101 = 101,
  E200 = 200, E201 = 201, E202 = 202, E203 = 203, E204 = 204, E210 = 210, E211 = 211,
  E300 = 300, E301 = 301,
  E400 = 400, E402 = 402, E403 = 403,
  E500 = 500, E501 = 501, E502 = 502, E503 = 503,
  E600 = 600, E601 = 601, E602 = 602, E603 = 603, E604 = 604, E605 = 605, E606 = 606, E607 = 607,
  E700 = 700, E701 = 701, E710 = 710, E711 = 711, E712 = 712,
};

enum Cat { C_APPS = 0, C_LIBS, C_ENV, C_INJ, C_ODD, C_N };

struct MapEnt {
  uint64_t s = 0, e = 0, off = 0;
  char perm[5] = {0, 0, 0, 0, 0};
  std::string path;
  bool x() const { return perm[2] == 'x'; }
  bool w() const { return perm[1] == 'w'; }
};

struct Seg {  // an executable segment of one of our own libraries
  uint64_t s, e, off;
  std::string path, tag;
};

struct Lists {
  std::vector<std::string> warn, block, white;
  bool loaded = false;
  int64_t ver = 0, exp = 0;
};

struct Env {
  bool fed = false;
  std::vector<std::string> installed, launcher, probed;
  int jflags = 0;
};

struct Finding {
  int code, weight, cat;
  bool hard;
  std::string arg;
};

struct Ctx {
  bool inited = false, booted = false;
  std::string pkg, filesDir, libDir, apkJava, apkPath, appDir;
  int sdk = 0;
  Lists lists[2];  // 0 = apps, 1 = libs
  int64_t listAtMs[2] = {0, 0};
  int64_t minVer[2] = {0, 0};
  Env env;
  std::vector<MapEnt> baseline;
  std::vector<Seg> segs;
  std::string measuredCert;
  bool certLearning = false;
  std::vector<std::string> extraExecAllow;  // host tests only
  std::string certOverride;                 // host tests only
  bool noWorkers = false;                   // host tests only
  uint8_t secret[16] = {0};
};
Ctx& ctx();

// ---- findings / verdict (ac_core.cpp)
void report(int code, int weight, bool hard, int cat, const std::string& arg);
int fatal_code();
int score();
std::vector<Finding> findings();
std::string message_for(int code, const std::string& arg);
void reset_state_for_tests();

// ---- checks (ac_checks.cpp)
bool read_maps(std::vector<MapEnt>& out);
std::string lower(const std::string& s);
bool lower_contains(const std::string& hay, const std::string& needle);
bool match_entry(const std::string& name, const std::string& pat);  // exact, or trailing '*' prefix
bool path_allowed_exec(const std::string& path);
bool is_jit_name(const std::string& path);
void check_maps(bool boot);
void check_proc_status();
void check_threads();
void check_hooks();
void check_integrity(bool full);
void check_time();
void check_env_native();
void check_frida_port();
void check_apk();
void discover_segments();
bool hook_a64(const uint32_t* insn, uintptr_t pc, bool (*ok)(uintptr_t));
bool hook_x64(const uint8_t* code, uintptr_t pc, bool (*ok)(uintptr_t));
bool speed_drift(int64_t libcDeltaMs, int64_t rawDeltaMs);

// ---- apk (ac_apk.cpp)
bool apk_cert_sha256(const std::string& path, uint8_t out[32], std::string& why);

// ---- core entry points used by jni + tests
int init(const std::string& filesDir, const std::string& libDir, const std::string& pkg, const std::string& apkJava, int sdk);
int feed_list(int kind, const std::string& envelope, int ageSec);  // kind 0 apps, 1 libs; returns 0 or E100/E101
int feed_env(const std::vector<std::string>& installed, const std::vector<std::string>& launcher,
             const std::vector<std::string>& probed, int jflags);
std::vector<std::string> watch_names();
int boot();
int poll();                  // fatal code that is already visible to the user, else 0
std::string message();       // message for the visible fatal
std::string debug_text();
void run_light();
void run_heavy();
void start_workers();

#ifdef AC_HOST_TEST
void test_set_stale(int ms);
void test_freeze_worker_a(bool freeze);
uint64_t test_beat_a();
uint64_t test_beat_b();
const AcApi* test_api();
#endif

}  // namespace ac
