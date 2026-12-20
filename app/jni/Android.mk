LOCAL_PATH := $(call my-dir)

# ---- libAntiCheat.so : only JNI_OnLoad + AC_Bind are exported, symbols stripped, strings encrypted at compile time
include $(CLEAR_VARS)
LOCAL_MODULE    := AntiCheat
LOCAL_SRC_FILES := ac/ac_crypto.cpp ac/ac_apk.cpp ac/ac_checks.cpp ac/ac_core.cpp ac/ac_jni.cpp
LOCAL_CPPFLAGS  := -std=c++14 -O2 -fvisibility=hidden -fvisibility-inlines-hidden -fno-rtti
LOCAL_LDLIBS    := -llog -ldl -lz
LOCAL_LDFLAGS   := -Wl,--version-script=$(LOCAL_PATH)/ac/exports.map -Wl,--gc-sections -Wl,-s
include $(BUILD_SHARED_LIBRARY)

# ---- libGame.so : the sample game. no link dependency on the AC, it dlopen(RTLD_NOLOAD)s it
include $(CLEAR_VARS)
LOCAL_MODULE    := Game
LOCAL_SRC_FILES := game/game.cpp
LOCAL_C_INCLUDES := $(LOCAL_PATH)/ac
LOCAL_CPPFLAGS  := -std=c++14 -O2 -fvisibility=hidden -fvisibility-inlines-hidden -fno-rtti
LOCAL_LDLIBS    := -llog -ldl
LOCAL_LDFLAGS   := -Wl,--version-script=$(LOCAL_PATH)/game/exports.map -Wl,--gc-sections -Wl,-s
include $(BUILD_SHARED_LIBRARY)
