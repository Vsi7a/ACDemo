package com.vsi7a.acdemo;

/** thin JNI surface of libAntiCheat.so. pure natives, no android imports. the C++ side binds these with RegisterNatives. */
public final class AcBridge {
    public static boolean loaded;

    static {
        try {
            System.loadLibrary("AntiCheat");
            loaded = true;
        } catch (Throwable t) {
            loaded = false;
        }
    }

    // jflags bits, must match ac_core.cpp
    public static final int JF_CANARY = 1, JF_HOOKSTACK = 2, JF_DEBUGGABLE = 4, JF_DEBUGGER = 8, JF_XPOSED = 16;

    static native int nInit(String filesDir, String nativeLibDir, String pkg, String apkPath, int sdk);

    /** kind 0 = apps.json, 1 = libs.json. ageSec 0 = fresh download, >0 = cached copy of that age. returns 0, 100 (no data) or 101 (bad signature) */
    static native int nFeedList(int kind, String json, int ageSec);

    /** package names from the signed lists that Java should probe directly with getPackageInfo */
    static native String[] nWatchNames();

    static native int nFeedEnv(String[] installed, String[] launcher, String[] probedHits, int jflags);

    /** runs the boot-time checks and starts the AC workers. returns the fatal code or 0 */
    static native int nBoot();

    /** fatal code that is visible to the user right now, else 0 */
    static native int nPoll();

    static native String nMessage();

    static native String nDebug();
}
