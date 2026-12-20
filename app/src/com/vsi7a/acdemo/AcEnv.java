package com.vsi7a.acdemo;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Debug;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * java-side facts for the native verdict. all of this goes through PackageManager, which hide-my-applist style modules can
 * filter, so the native side cross-checks: installed vs launcher vs direct probes vs canaries, and hunts for the hook framework itself.
 */
final class AcEnv {
    static String[] installed(Context c) {
        List<String> r = new ArrayList<String>();
        try {
            for (PackageInfo p : c.getPackageManager().getInstalledPackages(0)) r.add(p.packageName);
        } catch (Throwable ignored) {
        }
        return r.toArray(new String[0]);
    }

    static String[] launcher(Context c) {
        List<String> r = new ArrayList<String>();
        try {
            Intent i = new Intent(Intent.ACTION_MAIN);
            i.addCategory(Intent.CATEGORY_LAUNCHER);
            for (ResolveInfo ri : c.getPackageManager().queryIntentActivities(i, 0)) {
                if (ri.activityInfo != null && !r.contains(ri.activityInfo.packageName)) r.add(ri.activityInfo.packageName);
            }
        } catch (Throwable ignored) {
        }
        return r.toArray(new String[0]);
    }

    /** names from the signed lists that getPackageInfo() can see, even when getInstalledPackages() was filtered */
    static String[] probe(Context c, String[] names) {
        List<String> hit = new ArrayList<String>();
        PackageManager pm = c.getPackageManager();
        for (String n : names) {
            try {
                pm.getPackageInfo(n, 0);
                hit.add(n);
            } catch (PackageManager.NameNotFoundException e) {
                // not installed (or hidden from us, which the native side notices when launcher/installed disagree)
            } catch (Throwable ignored) {
            }
        }
        return hit.toArray(new String[0]);
    }

    private static boolean canaryFailed(Context c) {
        // these must exist on a real device. NameNotFound for them means the package list is being cut.
        String[] must = {c.getPackageName(), "com.android.settings", "com.android.systemui"};
        PackageManager pm = c.getPackageManager();
        for (String n : must) {
            try {
                pm.getPackageInfo(n, 0);
            } catch (PackageManager.NameNotFoundException e) {
                return true;
            } catch (Throwable t) {
                return true;
            }
        }
        return false;
    }

    private static final String[] HOOK_MARKS = {"LSPHooker", "de.robv.android.xposed", "org.lsposed", "EdHooker", "SandHook", "me.weishu.epic", "YAHFA", "com.saurik.substrate"};

    private static boolean hasHookFrame(StackTraceElement[] st) {
        if (st == null) return false;
        for (StackTraceElement e : st) {
            String s = e.getClassName();
            for (String m : HOOK_MARKS) if (s.contains(m)) return true;
        }
        return false;
    }

    private static boolean hookInStacks() {
        try {
            if (hasHookFrame(new Throwable().getStackTrace())) return true;
            for (Map.Entry<Thread, StackTraceElement[]> e : Thread.getAllStackTraces().entrySet()) {
                if (hasHookFrame(e.getValue())) return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean xposedClassVisible() {
        try {
            Class.forName("de.robv.android.xposed.XposedBridge", false, ClassLoader.getSystemClassLoader());
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    static int flags(Context c) {
        int f = 0;
        if (canaryFailed(c)) f |= AcBridge.JF_CANARY;
        if (hookInStacks()) f |= AcBridge.JF_HOOKSTACK;
        if ((c.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0) f |= AcBridge.JF_DEBUGGABLE;
        if (Debug.isDebuggerConnected()) f |= AcBridge.JF_DEBUGGER;
        if (xposedClassVisible()) f |= AcBridge.JF_XPOSED;
        return f;
    }
}
