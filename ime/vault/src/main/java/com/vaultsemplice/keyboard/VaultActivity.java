package com.vaultsemplice.keyboard;

import android.app.Activity;
import android.content.Intent;
import android.content.res.Configuration;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.window.OnBackInvokedDispatcher;
import android.widget.FrameLayout;
import android.widget.Toast;

/** The panel on a whole screen: opened from the app, from "Share" and from the menu that appears on selected text. */
public final class VaultActivity extends Activity implements VaultPanel.Host {
    static final String PAGE = "vault.page";
    private VaultPanel panel;
    private boolean replies;

    static boolean dark(Activity a) {
        return (a.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
    }

    /** Keeps the content away from the bars, the camera hole and the keyboard. */
    static void fit(FrameLayout root) {
        root.setOnApplyWindowInsetsListener((v, i) -> {
            if (android.os.Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets x = i.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                v.setPadding(x.left, x.top, x.right, x.bottom);
                return WindowInsets.CONSUMED;
            }
            v.setPadding(i.getSystemWindowInsetLeft(), i.getSystemWindowInsetTop(), i.getSystemWindowInsetRight(), i.getSystemWindowInsetBottom());
            return i.consumeSystemWindowInsets();
        });
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        // decrypted things and passwords stay out of screenshots and of the recent apps
        if (!BuildConfig.DEBUG) getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        FrameLayout root = new FrameLayout(this);
        fit(root);
        Intent i = getIntent();
        replies = Intent.ACTION_PROCESS_TEXT.equals(i.getAction()) && !i.getBooleanExtra(Intent.EXTRA_PROCESS_TEXT_READONLY, false);
        panel = new VaultPanel(this, this, dark(this));
        root.addView(panel);
        setContentView(root);
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, this::goBack);
        }
        open(i);
    }

    private void open(Intent i) {
        CharSequence text = Intent.ACTION_PROCESS_TEXT.equals(i.getAction()) ? i.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)
            : Intent.ACTION_SEND.equals(i.getAction()) ? i.getCharSequenceExtra(Intent.EXTRA_TEXT) : null;
        Uri file = Intent.ACTION_SEND.equals(i.getAction()) ? stream(i) : null;
        if (file != null) {
            panel.start();
            Handler main = new Handler(Looper.getMainLooper());
            new Thread(() -> {
                try {
                    Source s = Source.read(this, file);
                    main.post(() -> { if (!isDestroyed()) panel.startWith(s); });
                } catch (VaultException | OutOfMemoryError e) {
                    main.post(() -> Toast.makeText(this, T.error(e), Toast.LENGTH_LONG).show());
                }
            }).start();
        } else if (text != null && text.length() > 0) {
            String vault = Vaults.find(text);
            if (vault != null) panel.startOpen(vault);
            else panel.startEncryptText(text.toString(), replies);
        } else switch (String.valueOf(i.getStringExtra(PAGE))) {
            case "people" -> panel.startPeople();
            case "qr" -> panel.startQr();
            default -> panel.start();
        }
    }

    @SuppressWarnings("deprecation")
    private static Uri stream(Intent i) {
        Object u = i.getParcelableExtra(Intent.EXTRA_STREAM);
        return u instanceof Uri ? (Uri) u : null;
    }

    private void goBack() {
        if (!panel.back()) finish();
    }

    @Override
    public void onBackPressed() {
        goBack();
    }

    @Override
    protected void onDestroy() {
        panel.destroy();
        super.onDestroy();
    }

    @Override public boolean inKeyboard() { return false; }

    @Override public boolean canInsert() { return replies; }

    @Override
    public boolean insert(CharSequence text, boolean replaceField) {
        setResult(RESULT_OK, new Intent().putExtra(Intent.EXTRA_PROCESS_TEXT, text));
        finish();
        return true;
    }

    @Override public boolean canSend() { return false; }

    @Override public void send() {}

    @Override public CharSequence fieldText() { return null; }

    @Override public boolean acceptsImage(String mime) { return false; }

    @Override public boolean insertImage(Uri uri, String mime, String label) { return false; }

    @Override public String app() { return null; }

    @Override public void onPage(boolean typing) {}

    @Override
    public void openSettings() {
        HomeActivity.openSettings(this, null);
    }

    @Override public void close() { finish(); }
}
