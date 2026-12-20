package com.vsi7a.acdemo;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/** fetch + cache of the signed json files. NOTHING here is trusted: the native side verifies the signature. */
final class AcNet {
    static String fetch(String url) {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(url + "?t=" + System.currentTimeMillis()).openConnection();
            c.setConnectTimeout(AcConfig.HTTP_TIMEOUT_MS);
            c.setReadTimeout(AcConfig.HTTP_TIMEOUT_MS);
            c.setUseCaches(false);
            c.setRequestProperty("Cache-Control", "no-cache");
            if (c.getResponseCode() != 200) return null;
            InputStream in = c.getInputStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                if (out.size() > (1 << 20)) return null;
            }
            in.close();
            return out.toString("UTF-8");
        } catch (Throwable t) {
            return null;
        } finally {
            if (c != null) c.disconnect();
        }
    }

    static void save(File dir, String name, String text) {
        try {
            FileOutputStream o = new FileOutputStream(new File(dir, name));
            o.write(text.getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) {
        }
    }

    static String load(File dir, String name) {
        try {
            File f = new File(dir, name);
            if (!f.exists()) return null;
            FileInputStream in = new FileInputStream(f);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            in.close();
            return out.toString("UTF-8");
        } catch (Throwable t) {
            return null;
        }
    }

    static int ageSec(File dir, String name) {
        long age = (System.currentTimeMillis() - new File(dir, name).lastModified()) / 1000;
        if (age < 1) age = 1;  // a cached copy is never "fresh" (0 is reserved for downloads)
        return age > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) age;
    }
}
