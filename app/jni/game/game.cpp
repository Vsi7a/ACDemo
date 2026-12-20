// game.cpp - tiny shooter-clicker used as the thing to cheat on.
// anti-cheat coupling (what makes "just delete the AC call" not enough):
//   * every value (hp, ammo, coins, score, level) is a SecInt: encoded twice, once with a key that comes from libAntiCheat
//     (poisoned after any finding), once with an independent shadow encoding. disagreement = somebody wrote it -> E-500.
//   * AC itself calls verify_all() on every light pass, so tampering is noticed without the game reading the value.
//   * coins / hp / ammo also exist as plain decoy ints (honeypots) that are never read back; a memory editor finds those first.
//   * valuable actions (upgrade, submit) ask the AC for a token, which also triggers a check pass right before the action.
//   * libGame binds to libAntiCheat with dlopen(RTLD_NOLOAD); not loaded -> E-501, loaded but never booted -> E-503.
#include <dlfcn.h>
#include <jni.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <string>

#include "../ac/ac_api.h"
#include "../ac/ac_str.h"

namespace {

enum { E500 = 500, E501 = 501, E503 = 503 };

const AcApi* g_ac = nullptr;
pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
std::atomic<int> g_fatal(0);
std::atomic<int> g_threadUp(0);
long long g_initAt = 0;
bool g_ready = false;

long long now_ms() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

uint32_t rotl(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

uint32_t g_rs = 0x9E3779B9u;
uint32_t rnd32() {
  g_rs ^= g_rs << 13;
  g_rs ^= g_rs >> 17;
  g_rs ^= g_rs << 5;
  return g_rs;
}

bool bind_ac() {
  if (g_ac) return true;
  void* h = dlopen(AC_S("libAntiCheat.so"), RTLD_NOLOAD | RTLD_LAZY);
  if (!h) return false;
  typedef const AcApi* (*BindFn)(uint32_t);
  BindFn f = (BindFn)dlsym(h, AC_S("AC_Bind"));
  if (!f) return false;
  const AcApi* a = f((uint32_t)now_ms());
  if (!a || a->magic != AC_API_MAGIC || a->size < sizeof(AcApi)) return false;
  g_ac = a;
  return true;
}

void set_fatal(int code) {
  int z = 0;
  g_fatal.compare_exchange_strong(z, code);
}

void tamper(const char* what) {
  if (g_ac) g_ac->report(E500, what);
  set_fatal(E500);
}

// ---------------------------------------------------------------- secure ints
struct SecInt {
  uint32_t a;     // v ^ salt ^ AC key
  uint32_t b;     // ~(rotl(v,7) + salt)   shadow, no AC dependency
  uint32_t chk;   // mix of v and salt
  uint32_t salt;
  uint32_t slot;
};

uint32_t mix(uint32_t v, uint32_t salt) { return (v * 2654435761u) ^ rotl(salt, 11) ^ 0xA5C3E1F7u; }

void sec_set(SecInt& s, uint32_t slot, uint32_t v) {
  s.slot = slot;
  s.salt = rnd32() | 1u;
  s.a = v ^ s.salt ^ g_ac->key(slot);
  s.b = ~(rotl(v, 7) + s.salt);
  s.chk = mix(v, s.salt);
}

// returns true when consistent; *out always gets the shadow value (what the game really had)
bool sec_get(const SecInt& s, uint32_t* out) {
  uint32_t v2 = rotr(~s.b - s.salt, 7);
  uint32_t v1 = s.a ^ s.salt ^ g_ac->key(s.slot);
  *out = v2;
  return v1 == v2 && s.chk == mix(v2, s.salt);
}

SecInt g_hp, g_ammo, g_coins, g_score, g_level;
volatile int32_t g_decoy[3];  // coins, hp, ammo as plain ints. never read back by the game.
int g_targets = 0, g_deaths = 0;
long long g_lastSpawn = 0, g_lastHit = 0;
char g_last[96] = "ready";
uint64_t g_lastToken = 0;

uint32_t get(const SecInt& s) {
  uint32_t v;
  if (!sec_get(s, &v)) tamper("secint");
  return v;
}

void decoy(int i, uint32_t v) {
  g_decoy[i] = (int32_t)v;
  g_ac->honey((uint32_t)i, &g_decoy[i], (int32_t)v);
}

void set_hp(uint32_t v) { sec_set(g_hp, 1, v); decoy(1, v); }
void set_ammo(uint32_t v) { sec_set(g_ammo, 2, v); decoy(2, v); }
void set_coins(uint32_t v) { sec_set(g_coins, 3, v); decoy(0, v); }
void set_score(uint32_t v) { sec_set(g_score, 4, v); }
void set_level(uint32_t v) { sec_set(g_level, 5, v); }

int verify_all() {  // called from libAntiCheat's worker on every light pass
  if (pthread_mutex_trylock(&g_mu)) return 0;
  int bad = 0;
  if (g_ready) {
    const SecInt* all[] = {&g_hp, &g_ammo, &g_coins, &g_score, &g_level};
    for (const SecInt* s : all) {
      uint32_t v;
      if (!sec_get(*s, &v)) bad = 1;
    }
  }
  pthread_mutex_unlock(&g_mu);
  return bad;
}

void init_state() {
  g_rs ^= (uint32_t)now_ms();
  set_hp(100);
  set_ammo(12);
  set_coins(0);
  set_score(0);
  set_level(1);
  g_targets = 0;
  g_ready = true;
  g_lastSpawn = g_lastHit = now_ms();
}

// 0 = go, non-zero = game must not run
int gate() {
  if (g_fatal.load()) return g_fatal.load();
  if (!g_ac && !bind_ac()) {
    set_fatal(E501);
    return E501;
  }
  uint32_t st = g_ac->status();
  if (st == E503) {
    if (now_ms() - g_initAt > 30000) {
      set_fatal(E503);
      return E503;
    }
    return -1;  // AC still booting, wait
  }
  if (st) return (int)st;  // AC's own fatal, Java shows AC's message
  return 0;
}

void step() {
  g_ac->tick();
  pthread_mutex_lock(&g_mu);
  if (!g_ready) init_state();
  long long t = now_ms();
  if (g_targets < 5 && t - g_lastSpawn > 2000) {
    g_targets++;
    g_lastSpawn = t;
  }
  if (g_targets > 0 && t - g_lastHit > 3000) {
    uint32_t hp = get(g_hp);
    g_lastHit = t;
    if (hp <= (uint32_t)g_targets) {
      g_deaths++;
      g_targets = 0;
      set_hp(100);
      set_ammo(12);
      snprintf(g_last, sizeof(g_last), "you died");
    } else {
      set_hp(hp - (uint32_t)g_targets);
    }
  }
  pthread_mutex_unlock(&g_mu);
}

void* loop(void*) {
  for (;;) {
    int g = gate();
    if (g == 0) step();
    usleep(33000);
  }
  return nullptr;
}

// ---------------------------------------------------------------- JNI
jint n_init(JNIEnv*, jclass) {
  g_initAt = now_ms();
  if (!bind_ac()) {
    set_fatal(E501);
    return E501;
  }
  g_ac->set_verify(verify_all);
  if (!g_threadUp.exchange(1)) {
    pthread_t t;
    pthread_create(&t, nullptr, loop, nullptr);
    pthread_detach(t);
  }
  return 0;
}

jint n_action(JNIEnv*, jclass, jint id) {
  int g = gate();
  if (g) return g > 0 ? g : 0;
  uint64_t token = 0;
  bool wantToken = id == 4 || id == 5;
  if (wantToken) token = g_ac->token((uint32_t)id, (uint64_t)id);  // AC pass runs right before the valuable action; outside our lock
  pthread_mutex_lock(&g_mu);
  if (!g_ready) init_state();
  uint32_t lvl = get(g_level);
  switch (id) {
    case 1: {  // shoot
      uint32_t ammo = get(g_ammo);
      if (ammo == 0) snprintf(g_last, sizeof(g_last), "click. reload");
      else if (g_targets == 0) snprintf(g_last, sizeof(g_last), "nothing to shoot");
      else {
        set_ammo(ammo - 1);
        g_targets--;
        set_score(get(g_score) + 10 * lvl);
        set_coins(get(g_coins) + 3 + lvl);
        snprintf(g_last, sizeof(g_last), "hit");
      }
      break;
    }
    case 2:
      set_ammo(12);
      snprintf(g_last, sizeof(g_last), "reloaded");
      break;
    case 3:
      set_coins(get(g_coins) + 5 + lvl);
      snprintf(g_last, sizeof(g_last), "+%u coins", 5 + lvl);
      break;
    case 4: {
      uint32_t cost = 50 * lvl, coins = get(g_coins);
      if (coins >= cost) {
        set_coins(coins - cost);
        set_level(lvl + 1);
        snprintf(g_last, sizeof(g_last), "upgraded to level %u", lvl + 1);
      } else {
        snprintf(g_last, sizeof(g_last), "need %u coins", cost);
      }
      break;
    }
    case 5:
      g_lastToken = token;
      snprintf(g_last, sizeof(g_last), "score %u submitted", get(g_score));
      break;
  }
  pthread_mutex_unlock(&g_mu);
  return 0;
}

jstring n_state(JNIEnv* env, jclass) {
  if (!g_ac) return env->NewStringUTF("");
  pthread_mutex_lock(&g_mu);
  char buf[320];
  if (!g_ready) snprintf(buf, sizeof(buf), "starting...");
  else
    snprintf(buf, sizeof(buf), "HP %u   AMMO %u/12   COINS %u\nSCORE %u   LEVEL %u   TARGETS %d   DEATHS %d\n> %s\ntoken %016llx", get(g_hp), get(g_ammo),
             get(g_coins), get(g_score), get(g_level), g_targets, g_deaths, g_last, (unsigned long long)g_lastToken);
  pthread_mutex_unlock(&g_mu);
  return env->NewStringUTF(buf);
}

jint n_fatal(JNIEnv*, jclass) {
  int g = g_fatal.load();
  if (g) return g;
  if (g_ac) {
    uint32_t st = g_ac->status();
    if (st && st != E503) return (int)st;
  }
  return 0;
}

jstring n_fatal_msg(JNIEnv* env, jclass) {
  int g = g_fatal.load();
  std::string m;
  switch (g) {
    case E501: m = std::string(AC_S("AC not loaded.").c()); break;
    case E503: m = std::string(AC_S("Anti-cheat is not initialized.").c()); break;
    case E500: m = std::string(AC_S("Detected an write attempt. Access not granted.").c()); break;
    default: m = std::string(AC_S("Integrity check failed.").c()); break;
  }
  if (g) m += "\n\nE-" + std::to_string(g);
  return env->NewStringUTF(m.c_str());
}

}  // namespace

#ifdef AC_HOST_TEST
extern "C" JNIEXPORT void JNICALL Java_com_vsi7a_acdemo_Harness_corrupt(JNIEnv*, jclass, jint w);
#endif

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
  JNIEnv* env = nullptr;
  if (vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
  bind_ac();  // result is checked again on init() and on every step
  acs::Str cls = AC_S("com/vsi7a/acdemo/Game");
  jclass c = env->FindClass(cls.c());
  if (!c) return JNI_ERR;
  acs::Str n0 = AC_S("init"), s0 = AC_S("()I");
  acs::Str n1 = AC_S("action"), s1 = AC_S("(I)I");
  acs::Str n2 = AC_S("state"), s2 = AC_S("()Ljava/lang/String;");
  acs::Str n3 = AC_S("fatal"), s3 = AC_S("()I");
  acs::Str n4 = AC_S("fatalMsg"), s4 = AC_S("()Ljava/lang/String;");
  JNINativeMethod m[] = {
      {(char*)n0.c(), (char*)s0.c(), (void*)n_init},  {(char*)n1.c(), (char*)s1.c(), (void*)n_action}, {(char*)n2.c(), (char*)s2.c(), (void*)n_state},
      {(char*)n3.c(), (char*)s3.c(), (void*)n_fatal}, {(char*)n4.c(), (char*)s4.c(), (void*)n_fatal_msg},
  };
  if (env->RegisterNatives(c, m, sizeof(m) / sizeof(m[0])) != JNI_OK) return JNI_ERR;
  return JNI_VERSION_1_6;
}

#ifdef AC_HOST_TEST
// host-only: simulate "something wrote into my value" without having to locate the encoded fields
extern "C" JNIEXPORT void JNICALL Java_com_vsi7a_acdemo_Harness_corrupt(JNIEnv*, jclass, jint w) {
  if (w == 1) g_coins.a ^= 0x5a5au;
  if (w == 2) g_hp.b ^= 1u;
}
#endif
