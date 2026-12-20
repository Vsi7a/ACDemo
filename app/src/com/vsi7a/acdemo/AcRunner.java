package com.vsi7a.acdemo;

import android.content.Context;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;

import java.io.File;
import java.util.Random;

/** boot sequence + background refresh. everything that decides lives in native, this only moves data. */
final class AcRunner {
    interface Callback {
        void onBoot(int code);  // 0 = ok, else fatal code (message via AcBridge.nMessage())
    }

    private static volatile boolean started;

    static void start(final Context app, final Callback cb) {
        if (started) return;
        started = true;
        final Handler ui = new Handler(Looper.getMainLooper());
        Thread t = new Thread(new Runnable() {
            public void run() {
                int code = boot(app);
                final int c = code;
                ui.post(new Runnable() {
                    public void run() {
                        cb.onBoot(c);
                    }
                });
                if (code == 0) loop(app);
            }
        }, "ac-boot");
        t.setDaemon(true);
        t.start();
    }

    private static int boot(Context app) {
        File dir = app.getFilesDir();
        AcBridge.nInit(dir.getAbsolutePath(), app.getApplicationInfo().nativeLibraryDir, app.getPackageName(),
                app.getApplicationInfo().sourceDir, Build.VERSION.SDK_INT);
        refreshLists(app, true);
        refreshEnv(app);
        return AcBridge.nBoot();
    }

    /** one list: fresh download if possible, else the cached copy (native checks signature, expiry, rollback and cache ttl) */
    private static void feed(File dir, int kind, String file) {
        String name = "ac_" + file;
        String text = AcNet.fetch(AcConfig.BASE_URL + file);
        if (text != null) {
            int r = AcBridge.nFeedList(kind, text, 0);
            if (r == 0) AcNet.save(dir, name, text);  // only a verified list is worth caching
            return;
        }
        String cached = AcNet.load(dir, name);
        if (cached != null) AcBridge.nFeedList(kind, cached, AcNet.ageSec(dir, name));
        else AcBridge.nFeedList(kind, "", 0);  // nothing at all -> E-100 "Get data error"
    }

    private static void refreshLists(Context app, boolean first) {
        File dir = app.getFilesDir();
        feed(dir, 0, AcConfig.APPS_FILE);
        feed(dir, 1, AcConfig.LIBS_FILE);
    }

    private static void refreshEnv(Context app) {
        String[] watch = AcBridge.nWatchNames();
        AcBridge.nFeedEnv(AcEnv.installed(app), AcEnv.launcher(app), AcEnv.probe(app, watch), AcEnv.flags(app));
    }

    private static void loop(final Context app) {
        Random rnd = new Random();
        long nextList = System.currentTimeMillis() + AcConfig.LIST_REFRESH_SEC * 1000L;
        long nextEnv = System.currentTimeMillis() + jitter(rnd);
        for (;;) {
            try {
                Thread.sleep(5000);
            } catch (InterruptedException e) {
                return;
            }
            long now = System.currentTimeMillis();
            if (now >= nextList) {
                refreshLists(app, false);
                nextList = now + AcConfig.LIST_REFRESH_SEC * 1000L;
            }
            if (now >= nextEnv) {
                refreshEnv(app);
                nextEnv = now + jitter(rnd);
            }
        }
    }

    private static long jitter(Random r) {
        int span = AcConfig.ENV_REFRESH_MAX_SEC - AcConfig.ENV_REFRESH_MIN_SEC;
        return (AcConfig.ENV_REFRESH_MIN_SEC + r.nextInt(span + 1)) * 1000L;
    }
}
