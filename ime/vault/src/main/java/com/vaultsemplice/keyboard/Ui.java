package com.vaultsemplice.keyboard;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.graphics.drawable.StateListDrawable;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Colours and small pieces shared by the panel in the keyboard and by the screens of the app. */
final class Ui {
    final Context c;
    final boolean dark;
    final int bg, card, stroke, text, muted, accent, onAccent, soft, ok, bad;
    private final float d;

    Ui(Context c, boolean dark) {
        this.c = c;
        this.dark = dark;
        d = c.getResources().getDisplayMetrics().density;
        bg = dark ? 0xFF10141C : 0xFFECEFF5;
        card = dark ? 0xFF1C2230 : 0xFFFFFFFF;
        stroke = dark ? 0xFF2C3446 : 0xFFD7DDE8;
        text = dark ? 0xFFF1F4FA : 0xFF131A26;
        muted = dark ? 0xFFA3AEC2 : 0xFF566176;
        accent = dark ? 0xFF7FAEFF : 0xFF1D5FE0;
        onAccent = dark ? 0xFF0B1B38 : 0xFFFFFFFF;
        soft = dark ? 0xFF23304A : 0xFFDFE9FD;
        ok = dark ? 0xFF6FD6A0 : 0xFF12804A;
        bad = dark ? 0xFFFF9C94 : 0xFFB3261E;
    }

    int dp(float v) {
        return Math.round(v * d);
    }

    GradientDrawable round(int color, float radius, int strokeColor) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(radius));
        if (strokeColor != 0) g.setStroke(Math.max(1, dp(1)), strokeColor);
        return g;
    }

    Drawable press(int color, float radius, int strokeColor) {
        return new RippleDrawable(ColorStateList.valueOf((dark ? Color.WHITE : Color.BLACK) & 0x00FFFFFF | 0x22000000), round(color, radius, strokeColor), round(Color.WHITE, radius, 0));
    }

    Drawable fieldBackground() {
        StateListDrawable s = new StateListDrawable();
        GradientDrawable on = round(card, 14, accent);
        on.setStroke(dp(2), accent);
        s.addState(new int[] {android.R.attr.state_activated}, on);
        s.addState(new int[] {android.R.attr.state_focused}, on);
        s.addState(new int[0], round(card, 14, stroke));
        return s;
    }

    TextView label(CharSequence t, float sp, int color, boolean bold) {
        TextView v = new TextView(c);
        v.setText(t);
        v.setTextSize(sp);
        v.setTextColor(color);
        if (bold) v.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        return v;
    }

    ImageView icon(int res, int color, int size) {
        ImageView v = new ImageView(c);
        v.setImageResource(res);
        v.setImageTintList(ColorStateList.valueOf(color));
        v.setLayoutParams(new LinearLayout.LayoutParams(dp(size), dp(size)));
        return v;
    }

    /** 44 dp touch target with a 22 dp icon. */
    ImageView iconButton(int res, String description, View.OnClickListener click) {
        ImageView v = new ImageView(c);
        v.setImageResource(res);
        v.setImageTintList(ColorStateList.valueOf(text));
        v.setPadding(dp(11), dp(11), dp(11), dp(11));
        v.setBackground(press(Color.TRANSPARENT, 22, 0));
        v.setContentDescription(description);
        v.setOnClickListener(click);
        v.setLayoutParams(new LinearLayout.LayoutParams(dp(44), dp(44)));
        return v;
    }

    LinearLayout row() {
        LinearLayout r = new LinearLayout(c);
        r.setGravity(Gravity.CENTER_VERTICAL);
        return r;
    }

    LinearLayout column() {
        LinearLayout r = new LinearLayout(c);
        r.setOrientation(LinearLayout.VERTICAL);
        return r;
    }

    LinearLayout card() {
        LinearLayout r = column();
        r.setBackground(round(card, 18, stroke));
        r.setPadding(dp(14), dp(12), dp(14), dp(12));
        return r;
    }

    LinearLayout.LayoutParams lp(int w, int h, float weight, int left, int top, int right, int bottom) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(w, h, weight);
        p.setMargins(dp(left), dp(top), dp(right), dp(bottom));
        return p;
    }

    LinearLayout.LayoutParams wide(int top) {
        return lp(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, 0, 0, top, 0, 0);
    }

    LinearLayout button(int icon, String title, boolean primary, Runnable click) {
        LinearLayout b = row();
        b.setGravity(Gravity.CENTER);
        b.setMinimumHeight(dp(46));
        b.setPadding(dp(14), dp(8), dp(16), dp(8));
        int fg = primary ? onAccent : text;
        b.setBackground(press(primary ? accent : card, 23, primary ? 0 : stroke));
        if (icon != 0) {
            ImageView i = icon(icon, fg, 19);
            ((LinearLayout.LayoutParams) i.getLayoutParams()).rightMargin = dp(8);
            b.addView(i);
        }
        TextView t = label(title, 15, fg, true);
        t.setMaxLines(2);
        t.setEllipsize(TextUtils.TruncateAt.END);
        b.addView(t);
        b.setContentDescription(title);
        b.setClickable(true);
        b.setFocusable(true);
        b.setOnClickListener(v -> click.run());
        return b;
    }

    /** Buttons side by side with the same width. */
    LinearLayout buttons(View... views) {
        LinearLayout r = row();
        for (int i = 0; i < views.length; i++) r.addView(views[i], lp(0, ViewGroup.LayoutParams.MATCH_PARENT, 1, i == 0 ? 0 : 8, 0, 0, 0));
        return r;
    }

    TextView chip(String title, boolean on, Runnable click) {
        TextView t = label(title, 14, on ? onAccent : text, on);
        t.setGravity(Gravity.CENTER);
        t.setMinHeight(dp(38));
        t.setPadding(dp(14), 0, dp(14), 0);
        t.setBackground(press(on ? accent : card, 19, on ? 0 : stroke));
        t.setSelected(on);
        t.setOnClickListener(v -> click.run());
        return t;
    }

    HorizontalScrollView chips(View... views) {
        LinearLayout r = row();
        for (int i = 0; i < views.length; i++) r.addView(views[i], lp(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, 0, i == 0 ? 0 : 8, 0, 0, 0));
        HorizontalScrollView s = new HorizontalScrollView(c);
        s.setHorizontalScrollBarEnabled(false);
        s.addView(r);
        return s;
    }

    /** Settings-like row with an on/off chip. */
    View toggle(String title, boolean on, java.util.function.Consumer<Boolean> change) {
        LinearLayout r = row();
        r.setMinimumHeight(dp(44));
        r.addView(label(title, 14, text, false), lp(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1, 2, 4, 10, 4));
        android.widget.Switch s = new android.widget.Switch(c);
        s.setChecked(on);
        s.setContentDescription(title);
        s.setThumbTintList(new ColorStateList(new int[][] {{android.R.attr.state_checked}, {}}, new int[] {accent, muted}));
        s.setTrackTintList(new ColorStateList(new int[][] {{android.R.attr.state_checked}, {}}, new int[] {accent & 0x66FFFFFF, muted & 0x55FFFFFF}));
        s.setOnCheckedChangeListener((v, value) -> change.accept(value));
        r.addView(s);
        return r;
    }
}
