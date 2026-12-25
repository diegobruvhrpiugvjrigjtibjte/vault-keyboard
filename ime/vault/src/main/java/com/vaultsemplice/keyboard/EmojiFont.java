package com.vaultsemplice.keyboard;

import android.content.Context;
import android.graphics.Paint;
import android.graphics.Typeface;
import android.icu.lang.UCharacter;
import android.icu.lang.UProperty;
import android.widget.TextView;

/**
 * The Noto 3D emoji of Android 17, packed in the app so that they look the same on every phone from
 * Android 10. The font also holds digits, # and * (parts of the keycap emoji): it is used only for
 * labels that really are emoji.
 */
public final class EmojiFont {
    private static volatile Typeface sFont;
    private static volatile boolean sFailed;

    private EmojiFont() {}

    public static boolean isEmoji(CharSequence label) {
        if (label == null || label.length() == 0 || label.length() > 40) return false;
        int first = Character.codePointAt(label, 0);
        if (first >= 0x1F000 && first <= 0x1FFFF) return true;
        boolean marked = false;
        for (int i = 0; i < label.length(); i++) {
            char c = label.charAt(i);
            if (c == '\uFE0F' || c == '\u20E3') marked = true;
        }
        if (marked) return first < 0x3300;
        return first >= 0x2000 && UCharacter.hasBinaryProperty(first, UProperty.EMOJI_PRESENTATION);
    }

    public static Typeface get(Context context) {
        Typeface font = sFont;
        if (font == null && !sFailed) {
            synchronized (EmojiFont.class) {
                if (sFont == null && !sFailed) {
                    try {
                        sFont = Typeface.createFromAsset(context.getApplicationContext().getAssets(), "fonts/vault-noto-3d.ttf");
                    } catch (RuntimeException e) {
                        sFailed = true;
                    }
                }
                font = sFont;
            }
        }
        return font;
    }

    /** Sets the emoji font on the paint when the label is an emoji. Returns true when it did. */
    public static boolean apply(Context context, Paint paint, CharSequence label) {
        if (!isEmoji(label)) return false;
        Typeface font = get(context);
        if (font == null) return false;
        paint.setTypeface(font);
        return true;
    }

    public static void apply(TextView view) {
        if (!isEmoji(view.getText())) return;
        Typeface font = get(view.getContext());
        if (font != null) view.setTypeface(font);
    }
}
