// ac_api.h - the only thing libGame knows about libAntiCheat. shared header.
// libGame never links against libAntiCheat: it dlopen(RTLD_NOLOAD)s it and dlsym()s AC_Bind.
#pragma once
#include <stdint.h>

#define AC_API_MAGIC 0x41434C31u

struct AcApi {
  uint32_t magic;
  uint32_t size;
  uint32_t (*status)(void);                          // 0 = ok, 503 = not booted yet, else fatal code
  uint32_t (*key)(uint32_t slot);                    // coupling key. changes (poisoned) after any fatal finding
  uint64_t (*token)(uint32_t action, uint64_t value);// action token, also triggers a light check pass
  void (*tick)(void);                                // call from the game loop: heartbeat + fallback checks
  void (*report)(uint32_t code, const char* arg);    // game found tampering (E-500)
  void (*set_verify)(int (*fn)(void));               // AC calls fn() on every light pass, non-zero = tampered
  void (*honey)(uint32_t idx, volatile int32_t* addr, int32_t expected);  // decoy value the game never reads back
  uint64_t (*beat)(void);                            // AC worker heartbeat counter
};

extern "C" __attribute__((visibility("default"))) const AcApi* AC_Bind(uint32_t nonce);
