package com.vaultsemplice.keyboard;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.text.InputType;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.InputMethodInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** First screen of the app: turning the keyboard on in two taps, trying it, and the way to everything else. */
public final class HomeActivity extends Activity {
    private Ui ui;
    private LinearLayout page;
    private EditText test;

    static void openSettings(Context c, String deepLink) {
        Intent i = new Intent().setComponent(new ComponentName(c.getPackageName(), "com.anysoftkeyboard.ui.settings.MainSettingsActivity"));
        if (deepLink != null) i.setAction(Intent.ACTION_VIEW).setData(Uri.parse(deepLink));
        c.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        ui = new Ui(this, VaultActivity.dark(this));
        FrameLayout root = new FrameLayout(this);
        VaultActivity.fit(root);
        ScrollView s = new ScrollView(this);
        page = ui.column();
        page.setPadding(ui.dp(20), ui.dp(16), ui.dp(20), ui.dp(24));
        FrameLayout center = new FrameLayout(this);
        // on tablets the column stays readable
        int side = Math.max(0, (getResources().getDisplayMetrics().widthPixels - ui.dp(640)) / 2);
        center.setPadding(side, 0, side, 0);
        center.addView(page);
        s.addView(center);
        root.addView(s);
        setContentView(root);
        test = new EditText(this);
        test.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES);
        test.setHint(T.t("Try the keyboard here", "Prova qui la tastiera"));
        test.setTextSize(16);
        test.setTextColor(ui.text);
        test.setHintTextColor(ui.muted);
        test.setBackground(ui.fieldBackground());
        test.setPadding(ui.dp(16), ui.dp(14), ui.dp(16), ui.dp(14));
        test.setMinHeight(ui.dp(52));
    }

    @Override
    public void onWindowFocusChanged(boolean focus) {
        super.onWindowFocusChanged(focus);
        // back from the system settings or from the keyboard chooser
        if (focus) draw();
    }

    @Override
    protected void onResume() {
        super.onResume();
        draw();
    }

    private boolean enabled() {
        InputMethodManager m = getSystemService(InputMethodManager.class);
        for (InputMethodInfo i : m.getEnabledInputMethodList()) if (i.getPackageName().equals(getPackageName())) return true;
        return false;
    }

    private boolean chosen() {
        String id = Settings.Secure.getString(getContentResolver(), Settings.Secure.DEFAULT_INPUT_METHOD);
        return id != null && id.startsWith(getPackageName() + "/");
    }

    private void add(View v, int top) {
        page.addView(v, ui.lp(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, 0, 0, top, 0, 0));
    }

    private int drawn = -1;

    private void draw() {
        boolean on = enabled(), mine = on && chosen();
        int now = mine ? 2 : on ? 1 : 0;
        if (now == drawn) return;
        drawn = now;
        page.removeAllViews();
        LinearLayout top = ui.row();
        android.widget.ImageView logo = new android.widget.ImageView(this);
        logo.setImageDrawable(getApplicationInfo().loadIcon(getPackageManager()));
        top.addView(logo, ui.lp(ui.dp(52), ui.dp(52), 0, 0, 0, 14, 0));
        LinearLayout names = ui.column();
        names.addView(ui.label("Vault Keyboard", 24, ui.text, true));
        names.addView(ui.label(T.t("The keyboard that encrypts", "La tastiera che cifra"), 15, ui.muted, false));
        top.addView(names);
        add(top, 0);

        if (!mine) {
            LinearLayout c = ui.card();
            c.setPadding(ui.dp(16), ui.dp(16), ui.dp(16), ui.dp(16));
            c.addView(ui.label(on ? T.t("One tap left", "Manca un tocco") : T.t("Turn it on", "Attivala"), 18, ui.text, true));
            TextView why = ui.label(on ? T.t("Choose Vault Keyboard as the keyboard to write with. You can go back to the old one whenever you want.", "Scegli Vault Keyboard come tastiera con cui scrivere. Puoi tornare a quella di prima quando vuoi.")
                : T.t("In the list that opens turn on Vault Keyboard. Android shows a warning for every keyboard: this one has no internet permission, so it cannot send what you write.", "Nell'elenco che si apre accendi Vault Keyboard. Android mostra un avviso per ogni tastiera: questa non ha il permesso di usare internet, quindi non può mandare quello che scrivi."), 15, ui.muted, false);
            why.setLineSpacing(0, 1.12f);
            c.addView(why, ui.lp(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, 0, 0, 6, 0, 14));
            c.addView(ui.button(on ? R.drawable.vk_check : R.drawable.vk_settings, on ? T.t("Choose it as my keyboard", "Sceglila come tastiera") : T.t("Open the keyboard list", "Apri l'elenco delle tastiere"), true, () -> {
                if (on) getSystemService(InputMethodManager.class).showInputMethodPicker();
                else startActivity(new Intent(Settings.ACTION_INPUT_METHOD_SETTINGS));
            }));
            add(c, 20);
        }
        if (test.getParent() != null) ((ViewGroup) test.getParent()).removeView(test);
        if (on) add(test, 20);

        add(entry(R.drawable.vk_lock, T.t("Encrypt and open", "Cifra e apri"), T.t("Messages, photos, files and QR codes", "Messaggi, foto, file e QR code"), () -> vault("home")), 20);
        add(entry(R.drawable.vk_people, T.t("Contacts and keys", "Contatti e chiavi"), T.t("Who you write to, and your post-quantum key", "A chi scrivi, e la tua chiave post-quantum"), () -> vault("people")), 10);
        add(entry(R.drawable.vk_image, T.t("Look", "Aspetto"), T.t("Light, dark, black or your colours", "Chiaro, scuro, nero o i tuoi colori"), () -> openSettings(this, "anysoftkeyboard://settings/ui/themes")), 10);
        add(entry(R.drawable.vk_message, T.t("Languages", "Lingue"), T.t("Italian, English, Spanish, French, German", "Italiano, inglese, spagnolo, francese, tedesco"), () -> openSettings(this, "anysoftkeyboard://settings/language/layouts")), 10);
        add(entry(R.drawable.vk_settings, T.t("All the settings", "Tutte le impostazioni"), T.t("Correction, gestures, sounds, backup", "Correzione, gesti, suoni, copia di sicurezza"), () -> openSettings(this, null)), 10);
        TextView n = ui.label(T.t("On messages: select text, then “Vault” in the menu. From other apps: Share, then Vault.", "Nei messaggi: seleziona il testo, poi “Vault” nel menu. Dalle altre app: Condividi, poi Vault."), 14, ui.muted, false);
        n.setLineSpacing(0, 1.12f);
        add(n, 18);
    }

    private void vault(String where) {
        startActivity(new Intent(this, VaultActivity.class).putExtra(VaultActivity.PAGE, where));
    }

    private View entry(int icon, String one, String two, Runnable click) {
        LinearLayout r = ui.row();
        r.setBackground(ui.press(ui.card, 20, ui.stroke));
        r.setPadding(ui.dp(16), ui.dp(14), ui.dp(16), ui.dp(14));
        r.addView(ui.icon(icon, ui.accent, 24), ui.lp(ui.dp(24), ui.dp(24), 0, 0, 0, 16, 0));
        LinearLayout w = ui.column();
        w.addView(ui.label(one, 17, ui.text, true));
        w.addView(ui.label(two, 14, ui.muted, false));
        r.addView(w, ui.lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1, 0, 0, 0, 0));
        r.setClickable(true);
        r.setFocusable(true);
        r.setContentDescription(one + ", " + two);
        r.setOnClickListener(v -> click.run());
        return r;
    }
}
