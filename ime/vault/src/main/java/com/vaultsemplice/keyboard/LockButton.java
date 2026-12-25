package com.vaultsemplice.keyboard;

import android.annotation.SuppressLint;
import android.content.Context;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

/** The lock at the start of the suggestion strip. It says "Open" when the clipboard holds something encrypted. */
@SuppressLint("ViewConstructor")
public final class LockButton extends LinearLayout {
    private final Ui ui;
    private final ImageView icon;
    private final TextView word;

    public LockButton(Context c, boolean dark, int height, Runnable click) {
        super(c);
        ui = new Ui(c, dark);
        setGravity(Gravity.CENTER);
        setDefaultFocusHighlightEnabled(false);
        setPadding(ui.dp(6), ui.dp(4), ui.dp(4), ui.dp(4));
        LinearLayout pill = ui.row();
        pill.setGravity(Gravity.CENTER);
        pill.setPadding(ui.dp(11), 0, ui.dp(11), 0);
        pill.setMinimumWidth(ui.dp(42));
        pill.setBackground(ui.press(ui.accent, 16, 0));
        icon = ui.icon(R.drawable.vk_lock, ui.onAccent, 19);
        pill.addView(icon);
        word = ui.label("", 14, ui.onAccent, true);
        word.setPadding(ui.dp(6), 0, 0, 0);
        word.setVisibility(GONE);
        pill.addView(word);
        addView(pill, new LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.MATCH_PARENT));
        setLayoutParams(new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, height));
        pill.setOnClickListener(v -> click.run());
        pill.setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
        setOnClickListener(v -> click.run());
        setVault(false);
    }

    public void setVault(boolean something) {
        icon.setImageResource(something ? R.drawable.vk_unlock : R.drawable.vk_lock);
        word.setText(something ? T.t("Open", "Apri") : "");
        word.setVisibility(something ? VISIBLE : GONE);
        setContentDescription(something ? T.t("Open the encrypted content in the clipboard", "Apri il contenuto cifrato negli appunti") : T.t("Vault: encrypt, decrypt, QR code", "Vault: cifra, decifra, QR code"));
    }
}
