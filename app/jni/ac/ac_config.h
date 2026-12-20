// ac_config.h - one place to tune the anti-cheat. all knobs are constexpr.
#pragma once

namespace cfg {

// 1 = test mode: fatal shows immediately, message carries the E-code.
// 0 = deferred mode: fatal latches silently (game values get poisoned at once),
//     the dialog shows up after a random delay so the cheater can't tell which check caught him.
constexpr int kTestMode = 1;

// scheduler (all jittered, re-rolled every cycle)
constexpr int kLightMinMs = 5000;     // cheap checks: TracerPid, threads, maps diff, hooks, text page, honeypots
constexpr int kLightMaxMs = 12000;
constexpr int kHeavyMinMs = 120000;   // full checks: apk cert, env, frida port, full text hash, list recheck
constexpr int kHeavyMaxMs = 240000;
constexpr int kEventMinGapMs = 1500;  // game actions trigger a light pass, but not more often than this

// scoring
constexpr int kBanScore = 100;        // sum of soft findings (after per-category caps) >= this -> fatal
constexpr int kCapApps = 60;          // warn apps alone never ban
constexpr int kCapLibs = 60;
constexpr int kCapEnv = 60;
constexpr int kCapInj = 100;
constexpr int kCapOdd = 60;           // unknown exec paths / anonymous exec memory seen at boot: suspicious, but never a ban on their own
constexpr int kWarnWeight = 30;       // warn-list hit (app or lib)
constexpr int kKeywordWeight = 30;    // built-in keyword hit on a package name
constexpr int kRootWeight = 25;
constexpr int kMountWeight = 35;
constexpr int kPropWeight = 20;
constexpr int kEmuWeight = 60;
constexpr int kHideDiffWeight = 45;   // hidden-app discrepancies / canary failures
constexpr int kAnonExecWeight = 50;
constexpr int kOddPathWeight = 40;

constexpr bool kBlockEmulator = false;
constexpr int kMinPackages = 30;      // fewer than this (but > 0) is a soft anomaly

// lists / cache
constexpr int kCacheTtlSec = 6 * 3600;  // cached signed list is accepted this long when the network is down

// timing / liveness
constexpr int kHeartbeatStaleMs = 45000;  // AC worker or watchdog silent for this long -> E-502
constexpr int kGameBeatStaleMs = 60000;   // game loop silent (only checked once game bound)
constexpr int kHardKillMs = 15000;        // after the fatal is visible the process is killed if still alive
constexpr int kDeferMinMs = 90000;        // deferred mode: random delay before the fatal becomes visible
constexpr int kDeferMaxMs = 420000;
constexpr int kSpeedToleranceMs = 200;    // libc clock vs raw syscall clock drift allowed per sample

constexpr bool kDebugOverlay = true;      // nDebug() text + logcat. turn off for "release"

}  // namespace cfg
