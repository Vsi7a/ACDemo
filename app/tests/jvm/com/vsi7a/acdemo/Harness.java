package com.vsi7a.acdemo;

import java.io.*;
import java.nio.file.*;
import java.util.*;

/** drives the real AcBridge + Game jni surface on the host JVM, plus a "cheat engine" that edits our own memory through /proc/self/mem */
public class Harness {
    static native void corrupt(int which);

    static final String FIX = "/home/claude/acdemo/tests/fix/";
    static int fails = 0;

    static void check(boolean c, String msg) {
        if (!c) {
            fails++;
            System.out.println("    FAIL: " + msg);
        }
    }

    static String read(String f) throws Exception {
        return new String(Files.readAllBytes(Paths.get(FIX + f)), "UTF-8");
    }

    static String[] pkgs(int n, String... extra) {
        List<String> l = new ArrayList<String>();
        for (int i = 0; i < n; i++) l.add("com.android.app" + i);
        l.addAll(Arrays.asList(extra));
        return l.toArray(new String[0]);
    }

    static void init(boolean forged) throws Exception {
        File d = Files.createTempDirectory("acj").toFile();
        AcBridge.nInit(d.getAbsolutePath(), "", "com.test", FIX + "v2.apk", 33);
        int a = AcBridge.nFeedList(0, forged ? read("apps_forged.json") : read("apps_ok.json"), 0);
        int b = AcBridge.nFeedList(1, read("libs_ok.json"), 0);
        if (!forged) check(a == 0 && b == 0, "lists accepted over jni, got " + a + "/" + b);
    }

    static int boot(String[] installed, String[] launcher, String[] probed, int flags) {
        AcBridge.nFeedEnv(installed, launcher, probed, flags);
        return AcBridge.nBoot();
    }

    static int stateNum(String st, String key) {
        int i = st.indexOf(key + " ");
        if (i < 0) return -1;
        i += key.length() + 1;
        int j = i;
        while (j < st.length() && Character.isDigit(st.charAt(j))) j++;
        return Integer.parseInt(st.substring(i, j));
    }

    static void waitReady() throws Exception {
        for (int i = 0; i < 40; i++) {
            if (Game.state().contains("HP ")) return;
            Thread.sleep(100);
        }
    }

    /** the classic: search memory for the number on screen, overwrite every hit */
    static int memEditAll(int from, int to) throws Exception {
        int hits = 0;
        List<long[]> regions = new ArrayList<long[]>();
        BufferedReader r = new BufferedReader(new FileReader("/proc/self/maps"));
        String line;
        boolean prevGame = false;
        while ((line = r.readLine()) != null) {
            String[] p = line.trim().split("\\s+", 6);
            boolean game = p.length >= 6 && p[5].endsWith("libGame.so");
            boolean anon = p.length < 6;
            if (p[1].startsWith("rw") && (game || (prevGame && anon))) {
                String[] a = p[0].split("-");
                regions.add(new long[]{Long.parseUnsignedLong(a[0], 16), Long.parseUnsignedLong(a[1], 16)});
            }
            prevGame = game || (prevGame && anon && p[1].startsWith("rw"));
        }
        r.close();
        RandomAccessFile mem = new RandomAccessFile("/proc/self/mem", "rw");
        for (long[] g : regions) {
            byte[] buf = new byte[(int) (g[1] - g[0])];
            mem.seek(g[0]);
            mem.readFully(buf);
            for (int i = 0; i + 4 <= buf.length; i += 4) {
                int v = (buf[i] & 0xff) | (buf[i + 1] & 0xff) << 8 | (buf[i + 2] & 0xff) << 16 | (buf[i + 3] & 0xff) << 24;
                if (v == from) {
                    mem.seek(g[0] + i);
                    mem.write(new byte[]{(byte) to, (byte) (to >> 8), (byte) (to >> 16), (byte) (to >> 24)});
                    hits++;
                }
            }
        }
        mem.close();
        return hits;
    }

    public static void main(String[] args) throws Exception {
        String mode = args[0];
        boolean gameFirst = Game.loaded;  // libGame before libAntiCheat, like MainActivity
        if (mode.equals("no-ac")) {
            check(Game.loaded, "libGame loads");
            check(Game.init() == 501, "game without AC -> 501, got " + Game.init());
            check(Game.fatalMsg().startsWith("AC not loaded."), "message: " + Game.fatalMsg());
            check(Game.action(3) == 501, "actions refuse to run");
        } else if (mode.equals("normal")) {
            check(gameFirst && AcBridge.loaded, "both libs load");
            init(false);
            check(AcBridge.nWatchNames().length == 3, "watch names");
            int rc = boot(pkgs(60), pkgs(5), new String[0], 0);
            if (rc != 0) System.out.println(AcBridge.nDebug());
            check(rc == 0, "clean boot, got " + rc);
            check(AcBridge.nPoll() == 0 && AcBridge.nMessage().isEmpty(), "nothing fatal");
            check(AcBridge.nDebug().contains("LEARNING"), "learning mode prints the cert");
            check(Game.init() == 0, "game init");
            waitReady();
            String st = Game.state();
            check(st.contains("HP 100") && st.contains("AMMO 12/12") && st.contains("COINS 0"), "initial state: " + st);
            for (int i = 0; i < 4; i++) Game.action(3);  // collect
            st = Game.state();
            check(stateNum(st, "COINS") == 24, "coins after 4 collects: " + st);
            Thread.sleep(2300);  // a target spawns
            Game.action(1);
            st = Game.state();
            check(stateNum(st, "SCORE") == 10 && stateNum(st, "AMMO") == 11, "shoot: " + st);
            for (int i = 0; i < 6; i++) Game.action(3);
            Game.action(4);  // upgrade, costs 50 coins, asks AC for a token
            st = Game.state();
            check(stateNum(st, "LEVEL") == 2, "upgrade: " + st);
            Game.action(5);
            check(!Game.state().contains("token 0000000000000000"), "token issued: " + Game.state());
            Thread.sleep(1500);
            check(AcBridge.nPoll() == 0 && Game.fatal() == 0, "still clean after play");
        } else if (mode.equals("attack-decoy")) {
            init(false);
            check(boot(pkgs(60), pkgs(5), new String[0], 0) == 0, "boot");
            Game.init();
            waitReady();
            for (int i = 0; i < 3; i++) Game.action(3);
            int coins = stateNum(Game.state(), "COINS");
            int hits = memEditAll(coins, 99999);
            System.out.println("    memory editor: value " + coins + ", overwrote " + hits + " candidate(s)");
            check(hits >= 1, "editor found the plain decoy");
            Game.action(4);  // valuable action -> event-driven AC pass
            int c = AcBridge.nPoll();
            check(c == 602, "decoy write caught right at the next valuable action, got " + c);
            check(AcBridge.nMessage().startsWith("Detected an write attempt. Access not granted."), "message: " + AcBridge.nMessage());
            check(stateNum(Game.state(), "COINS") != 99999, "cheated value never reached the game");
        } else if (mode.equals("attack-secint")) {
            init(false);
            check(boot(pkgs(60), pkgs(5), new String[0], 0) == 0, "boot");
            Game.init();
            waitReady();
            corrupt(1);  // an editor that found the encoded field and wrote into it
            Game.state();  // any read of the value notices
            check(Game.fatal() == 500, "game-side tamper detection, got " + Game.fatal());
            check(AcBridge.nPoll() == 500, "reported to AC, got " + AcBridge.nPoll());
            check(Game.fatalMsg().startsWith("Detected an write attempt."), "message");
        } else if (mode.equals("attack-secint-silent")) {
            init(false);
            check(boot(pkgs(60), pkgs(5), new String[0], 0) == 0, "boot");
            Game.init();
            waitReady();
            corrupt(2);  // write to the shadow copy only, nobody reads hp: AC's verifier finds it on its own
            // light pass: event driven through a token action
            Game.action(5);
            check(AcBridge.nPoll() == 500, "AC-driven verify caught the unread tampered field, got " + AcBridge.nPoll());
        } else if (mode.equals("forged-list")) {
            File d = Files.createTempDirectory("acj").toFile();
            AcBridge.nInit(d.getAbsolutePath(), "", "com.test", FIX + "v2.apk", 33);
            int a = AcBridge.nFeedList(0, read("apps_forged.json"), 0);
            check(a == 101, "forged list -> 101, got " + a);
            check(AcBridge.nPoll() == 101, "fatal right away");
            check(AcBridge.nMessage().startsWith("Get data error. Check your internet connection or try again later."), "msg " + AcBridge.nMessage());
        } else if (mode.equals("no-data")) {
            File d = Files.createTempDirectory("acj").toFile();
            AcBridge.nInit(d.getAbsolutePath(), "", "com.test", FIX + "v2.apk", 33);
            check(AcBridge.nFeedList(0, "", 0) == 100, "no data");
            check(AcBridge.nPoll() == 100, "E-100 fatal at boot");
        } else if (mode.equals("block-app")) {
            init(false);
            int rc = boot(pkgs(60, "catch_.me_.if_.you_.can_"), pkgs(5), new String[0], 0);
            check(rc == 200, "block app -> 200, got " + rc);
            check(AcBridge.nMessage().startsWith("Detected suspicious app, delete \"catch_.me_.if_.you_.can_\" to play this game."), AcBridge.nMessage());
        } else if (mode.equals("no-apps")) {
            init(false);
            int rc = boot(new String[0], new String[0], new String[0], 0);
            check(rc == 201, "empty list -> 201, got " + rc);
            check(AcBridge.nMessage().startsWith("No apps on device. Try again if this an error."), AcBridge.nMessage());
        } else if (mode.equals("not-booted")) {
            init(false);
            // java side "forgot" to call nBoot(): game must not run
            check(Game.init() == 0, "game init ok");
            Thread.sleep(800);
            check(!Game.state().contains("HP "), "game does not start without a booted AC: " + Game.state());
            check(Game.action(1) == 0 && !Game.state().contains("HP "), "actions are ignored");
        }
        System.out.println((fails == 0 ? "  PASS " : "  FAIL ") + mode);
        System.exit(fails == 0 ? 0 : 1);
    }
}
