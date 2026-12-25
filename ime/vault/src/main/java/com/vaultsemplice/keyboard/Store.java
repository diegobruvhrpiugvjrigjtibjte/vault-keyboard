package com.vaultsemplice.keyboard;

import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.ContentValues;
import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.os.SystemClock;
import android.provider.MediaStore;
import java.io.OutputStream;
import java.util.HashMap;
import java.util.Map;
import org.json.JSONObject;

/** Small state of the panel: options, the password kept for a few minutes, counted opens, clipboard, Download folder. */
final class Store {
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static String sessionPassword;
    private static long sessionUntil;
    static final long SESSION_MS = 10 * 60 * 1000;
    private static final String CLIP_LABEL = "Vault Keyboard";

    private Store() {}

    static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences("vault_panel", Context.MODE_PRIVATE);
    }

    static boolean flag(Context c, String key, boolean fallback) {
        return prefs(c).getBoolean(key, fallback);
    }

    static void setFlag(Context c, String key, boolean value) {
        prefs(c).edit().putBoolean(key, value).apply();
    }

    // ------------------------------------------------- password for a few minutes

    static void remember(Context c, String password) {
        if (!flag(c, "session", true) || password == null || password.isEmpty()) return;
        sessionPassword = password;
        sessionUntil = SystemClock.elapsedRealtime() + SESSION_MS;
    }

    static String remembered() {
        if (sessionPassword != null && SystemClock.elapsedRealtime() > sessionUntil) sessionPassword = null;
        return sessionPassword == null ? "" : sessionPassword;
    }

    static void forget() {
        sessionPassword = null;
    }

    // ------------------------------------------------------------- counted opens

    private static SharedPreferences opens(Context c) {
        return c.getApplicationContext().getSharedPreferences("vault_opens", Context.MODE_PRIVATE);
    }

    static Map<String, Integer> openCounts(Context c) {
        Map<String, Integer> out = new HashMap<>();
        for (Map.Entry<String, ?> e : opens(c).getAll().entrySet()) if (e.getValue() instanceof Integer) out.put(e.getKey(), (Integer) e.getValue());
        return out;
    }

    static int openCount(Context c, byte[] vault) {
        try {
            VaultCrypto.Info info = VaultCrypto.inspect(vault);
            return info.version >= 4 ? 0 : opens(c).getInt(VaultCrypto.vaultId(info.meta), 0);
        } catch (Exception e) {
            return 0;
        }
    }

    static void countOpen(Context c, byte[] vault, VaultCrypto.DecryptedVault opened) {
        try {
            JSONObject meta = opened.meta != null ? opened.meta : VaultCrypto.inspect(vault).meta;
            if (meta.optInt("maxOpens", 0) <= 0) return;
            String id = VaultCrypto.vaultId(meta);
            int used = Math.max(opens(c).getInt(id, 0), meta.optInt("openCount", 0));
            // written at once: closing the app right after must not give the open back
            opens(c).edit().putInt(id, used + 1).commit();
        } catch (Exception ignored) {
            // vaults without limits have nothing to count
        }
    }

    // ----------------------------------------------------------------- clipboard

    static void copy(Context c, CharSequence text, boolean secret) {
        ClipboardManager m = (ClipboardManager) c.getSystemService(Context.CLIPBOARD_SERVICE);
        ClipData clip = ClipData.newPlainText(CLIP_LABEL, text);
        if (secret) {
            PersistableBundle x = new PersistableBundle();
            x.putBoolean("android.content.extra.IS_SENSITIVE", true);
            clip.getDescription().setExtras(x);
        }
        m.setPrimaryClip(clip);
        if (secret && flag(c, "autoclear", true)) {
            Context app = c.getApplicationContext();
            MAIN.postDelayed(() -> clearIfOurs(app), 60_000);
        }
    }

    private static void clearIfOurs(Context c) {
        try {
            ClipboardManager m = (ClipboardManager) c.getSystemService(Context.CLIPBOARD_SERVICE);
            ClipDescription d = m.getPrimaryClipDescription();
            if (d != null && CLIP_LABEL.contentEquals(d.getLabel() == null ? "" : d.getLabel()) && d.getExtras() != null) m.clearPrimaryClip();
        } catch (RuntimeException ignored) {
            // the clipboard is not ours to read right now
        }
    }

    // ----------------------------------------------------------- Download folder

    static void save(Context c, String name, String mime, byte[] bytes) throws Exception {
        ContentValues v = new ContentValues();
        v.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
        // a type Android does not know keeps the name exactly as it is (.vault, .vspriv, .vsrecap)
        v.put(MediaStore.MediaColumns.MIME_TYPE, mime == null ? "application/octet-stream" : mime);
        v.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/Vault Semplice");
        v.put(MediaStore.MediaColumns.IS_PENDING, 1);
        Uri u = c.getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
        if (u == null) throw new java.io.IOException("insert");
        try {
            try (OutputStream o = c.getContentResolver().openOutputStream(u)) {
                if (o == null) throw new java.io.IOException("open");
                o.write(bytes);
            }
            v.clear();
            v.put(MediaStore.MediaColumns.IS_PENDING, 0);
            c.getContentResolver().update(u, v, null, null);
        } catch (Exception e) {
            c.getContentResolver().delete(u, null, null);
            throw e;
        }
    }
}
