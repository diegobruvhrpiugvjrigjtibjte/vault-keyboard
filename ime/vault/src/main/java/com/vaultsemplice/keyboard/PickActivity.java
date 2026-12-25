package com.vaultsemplice.keyboard;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.MediaStore;
import android.widget.Toast;
import java.io.File;
import java.util.function.Consumer;

/**
 * A keyboard cannot ask for a file by itself: this invisible activity opens the file chooser or the
 * camera, reads the result and gives it back to the panel that asked.
 */
public final class PickActivity extends Activity {
    static final String MODE = "mode";
    static final int FILE = 1, IMAGE = 2, CAMERA = 3;
    private static Consumer<Source> sWaiting;
    private static long sAskedAt, sDeliveredAt;
    private File shot;

    static void ask(Context c, int mode, Consumer<Source> then) {
        sWaiting = then;
        sAskedAt = System.currentTimeMillis();
        c.startActivity(new Intent(c, PickActivity.class).putExtra(MODE, mode).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_MULTIPLE_TASK | Intent.FLAG_ACTIVITY_NO_ANIMATION));
    }

    static boolean waiting() {
        return sWaiting != null && System.currentTimeMillis() - sAskedAt < 15 * 60 * 1000;
    }

    /** The chooser has just closed: the system may still send a late "hide the keyboard". */
    static boolean justClosed() {
        return android.os.SystemClock.elapsedRealtime() - sDeliveredAt < 4000;
    }

    static void cancel() {
        sWaiting = null;
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (state != null) {
            String path = state.getString("shot");
            if (path != null) shot = new File(path);
            return;
        }
        int mode = getIntent().getIntExtra(MODE, FILE);
        try {
            if (mode == CAMERA) {
                shot = OutProvider.newFile(this, "shot", T.t("photo", "foto") + ".jpg");
                Uri out = OutProvider.uriFor(this, shot);
                Intent i = new Intent(MediaStore.ACTION_IMAGE_CAPTURE).putExtra(MediaStore.EXTRA_OUTPUT, out)
                    .addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION | Intent.FLAG_GRANT_READ_URI_PERMISSION);
                i.setClipData(android.content.ClipData.newRawUri("", out));
                startActivityForResult(i, mode);
            } else {
                startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType(mode == IMAGE ? "image/*" : "*/*"), mode);
            }
        } catch (ActivityNotFoundException | java.io.IOException | SecurityException e) {
            Toast.makeText(this, T.t("No app can do this on your phone.", "Nessuna app del telefono può farlo."), Toast.LENGTH_LONG).show();
            deliver(null);
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        if (shot != null) out.putString("shot", shot.getPath());
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (result != RESULT_OK || (request != CAMERA && (data == null || data.getData() == null))) {
            if (shot != null) shot.delete();
            deliver(null);
            return;
        }
        Uri uri = request == CAMERA ? null : data.getData();
        Handler main = new Handler(Looper.getMainLooper());
        new Thread(() -> {
            try {
                Source s;
                if (uri == null) {
                    byte[] b = java.nio.file.Files.readAllBytes(shot.toPath());
                    if (b.length == 0) throw Source.unreadable();
                    String stamp = new java.text.SimpleDateFormat("yyyyMMdd-HHmmss", java.util.Locale.ROOT).format(new java.util.Date());
                    s = new Source(T.t("photo-", "foto-") + stamp + ".jpg", "image/jpeg", b);
                    // the only copy on the phone: it goes as soon as it is in memory
                    shot.delete();
                } else {
                    s = Source.read(this, uri);
                }
                main.post(() -> deliver(s));
            } catch (Exception | OutOfMemoryError e) {
                main.post(() -> {
                    Toast.makeText(this, T.error(e), Toast.LENGTH_LONG).show();
                    deliver(null);
                });
            }
        }).start();
    }

    private void deliver(Source s) {
        Consumer<Source> then = sWaiting;
        sWaiting = null;
        sDeliveredAt = android.os.SystemClock.elapsedRealtime();
        if (then != null) then.accept(s);
        finishAndRemoveTask();
        overridePendingTransition(0, 0);
    }
}
