package com.vsi7a.acdemo;

/** jni surface of libGame.so (the thing to cheat on). */
public final class Game {
    public static boolean loaded;

    static {
        try {
            System.loadLibrary("Game");
            loaded = true;
        } catch (Throwable t) {
            loaded = false;
        }
    }

    /** 0 ok, 501 = AC not loaded */
    static native int init();

    /** 1 shoot, 2 reload, 3 collect, 4 upgrade, 5 submit score. returns a fatal code or 0 */
    static native int action(int id);

    static native String state();

    static native int fatal();

    static native String fatalMsg();
}
