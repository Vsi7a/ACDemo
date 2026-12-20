// ac_jni.cpp - JNI glue. natives are bound with RegisterNatives, class/method names live in AC_S() blobs,
// so the only exported symbols of libAntiCheat.so are JNI_OnLoad and AC_Bind.
#include <jni.h>

#include "ac_internal.h"

namespace {

std::string jstr(JNIEnv* env, jstring s) {
  if (!s) return std::string();
  const char* c = env->GetStringUTFChars(s, nullptr);
  std::string r = c ? c : "";
  if (c) env->ReleaseStringUTFChars(s, c);
  return r;
}

std::vector<std::string> jarr(JNIEnv* env, jobjectArray a) {
  std::vector<std::string> r;
  if (!a) return r;
  jsize n = env->GetArrayLength(a);
  for (jsize i = 0; i < n; i++) {
    jstring s = (jstring)env->GetObjectArrayElement(a, i);
    r.push_back(jstr(env, s));
    if (s) env->DeleteLocalRef(s);
  }
  return r;
}

jint n_init(JNIEnv* env, jclass, jstring filesDir, jstring libDir, jstring pkg, jstring apk, jint sdk) {
  return ac::init(jstr(env, filesDir), jstr(env, libDir), jstr(env, pkg), jstr(env, apk), sdk);
}

jint n_feed_list(JNIEnv* env, jclass, jint kind, jstring text, jint ageSec) {
  int r = ac::feed_list(kind, jstr(env, text), ageSec);
  // bad signature = somebody is serving us a list: always fatal. "no data" is fatal only at boot, later the cache ttl decides.
  if (r == ac::E101 || (r == ac::E100 && !ac::ctx().booted)) ac::report(r, 100, true, ac::C_ENV, kind ? "libs" : "apps");
  return r;
}

jobjectArray n_watch_names(JNIEnv* env, jclass) {
  std::vector<std::string> v = ac::watch_names();
  jclass sc = env->FindClass(AC_S("java/lang/String"));
  jobjectArray r = env->NewObjectArray((jsize)v.size(), sc, nullptr);
  for (size_t i = 0; i < v.size(); i++) {
    jstring s = env->NewStringUTF(v[i].c_str());
    env->SetObjectArrayElement(r, (jsize)i, s);
    env->DeleteLocalRef(s);
  }
  return r;
}

jint n_feed_env(JNIEnv* env, jclass, jobjectArray installed, jobjectArray launcher, jobjectArray probed, jint flags) {
  return ac::feed_env(jarr(env, installed), jarr(env, launcher), jarr(env, probed), flags);
}

jint n_boot(JNIEnv*, jclass) { return ac::boot(); }
jint n_poll(JNIEnv*, jclass) { return ac::poll(); }
jstring n_message(JNIEnv* env, jclass) { return env->NewStringUTF(ac::message().c_str()); }
jstring n_debug(JNIEnv* env, jclass) { return env->NewStringUTF(cfg::kDebugOverlay ? ac::debug_text().c_str() : ""); }

}  // namespace

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
  JNIEnv* env = nullptr;
  if (vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
  acs::Str cls = AC_S("com/vsi7a/acdemo/AcBridge");
  jclass c = env->FindClass(cls.c());
  if (!c) return JNI_ERR;

  acs::Str n0 = AC_S("nInit"), s0 = AC_S("(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;I)I");
  acs::Str n1 = AC_S("nFeedList"), s1 = AC_S("(ILjava/lang/String;I)I");
  acs::Str n2 = AC_S("nWatchNames"), s2 = AC_S("()[Ljava/lang/String;");
  acs::Str n3 = AC_S("nFeedEnv"), s3 = AC_S("([Ljava/lang/String;[Ljava/lang/String;[Ljava/lang/String;I)I");
  acs::Str n4 = AC_S("nBoot"), s4 = AC_S("()I");
  acs::Str n5 = AC_S("nPoll"), s5 = AC_S("()I");
  acs::Str n6 = AC_S("nMessage"), s6 = AC_S("()Ljava/lang/String;");
  acs::Str n7 = AC_S("nDebug"), s7 = AC_S("()Ljava/lang/String;");
  JNINativeMethod m[] = {
      {(char*)n0.c(), (char*)s0.c(), (void*)n_init},      {(char*)n1.c(), (char*)s1.c(), (void*)n_feed_list},
      {(char*)n2.c(), (char*)s2.c(), (void*)n_watch_names}, {(char*)n3.c(), (char*)s3.c(), (void*)n_feed_env},
      {(char*)n4.c(), (char*)s4.c(), (void*)n_boot},      {(char*)n5.c(), (char*)s5.c(), (void*)n_poll},
      {(char*)n6.c(), (char*)s6.c(), (void*)n_message},   {(char*)n7.c(), (char*)s7.c(), (void*)n_debug},
  };
  if (env->RegisterNatives(c, m, sizeof(m) / sizeof(m[0])) != JNI_OK) return JNI_ERR;
  return JNI_VERSION_1_6;
}
