package com.vaultsemplice.keyboard;

import android.annotation.SuppressLint;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Rect;
import android.text.Editable;
import android.text.Layout;
import android.view.MotionEvent;
import android.widget.EditText;
import java.text.BreakIterator;

/**
 * Text field that lives inside the keyboard itself: the keys write straight into it, so a password or a
 * message being encrypted never passes through the app in front. The keyboard window has no focus, hence
 * the caret drawn here.
 */
@SuppressLint({"AppCompatCustomView", "ViewConstructor"})
final class VaultField extends EditText {
    interface OnActivate {
        void activate(EditText field);
    }

    private final Paint caret = new Paint();
    private boolean active;
    private long shownAt;
    private final OnActivate onActivate;

    VaultField(Context c, int accent, OnActivate onActivate) {
        super(c);
        this.onActivate = onActivate;
        setShowSoftInputOnFocus(false);
        setCursorVisible(false);
        setLongClickable(false);
        setFocusable(false);
        caret.setColor(accent);
    }

    void setActive(boolean value) {
        active = value;
        shownAt = System.currentTimeMillis();
        setActivated(value);
        invalidate();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        Layout l = getLayout();
        if (!active || l == null) return;
        long phase = (System.currentTimeMillis() - shownAt) % 1000;
        if (phase < 550) {
            Rect r = caretRect(l);
            canvas.drawRect(r, caret);
        }
        postInvalidateDelayed(phase < 550 ? 550 - phase : 1000 - phase);
    }

    private Rect caretRect(Layout l) {
        int at = Math.max(0, Math.min(getSelectionEnd(), l.getText().length()));
        int line = l.getLineForOffset(at);
        int x = Math.round(l.getPrimaryHorizontal(at)) + getTotalPaddingLeft();
        int w = Math.max(2, Math.round(2 * getResources().getDisplayMetrics().density));
        return new Rect(x, l.getLineTop(line) + getTotalPaddingTop(), x + w, l.getLineBottom(line) + getTotalPaddingTop());
    }

    @SuppressLint("ClickableViewAccessibility")
    @Override
    public boolean onTouchEvent(MotionEvent e) {
        if (e.getAction() == MotionEvent.ACTION_UP) {
            onActivate.activate(this);
            setSelection(Math.max(0, Math.min(length(), getOffsetForPosition(e.getX(), e.getY()))));
            changed();
        }
        return true;
    }

    @Override
    public boolean performClick() {
        onActivate.activate(this);
        return true;
    }

    private void changed() {
        shownAt = System.currentTimeMillis();
        invalidate();
        post(() -> {
            Layout l = getLayout();
            if (l == null) return;
            Rect r = caretRect(l);
            // single line fields scroll sideways, long messages scroll the panel around them
            if (getMaxLines() == 1 || l.getLineCount() == 1) bringPointIntoView(getSelectionEnd());
            else {
                r.bottom += getPaddingBottom();
                requestRectangleOnScreen(r, true);
            }
        });
    }

    private int from() {
        return Math.max(0, Math.min(getSelectionStart(), getSelectionEnd()));
    }

    private int to() {
        return Math.max(0, Math.max(getSelectionStart(), getSelectionEnd()));
    }

    void type(CharSequence text) {
        getText().replace(from(), to(), text.toString());
        changed();
    }

    void backspace(boolean word) {
        Editable t = getText();
        int a = from(), b = to();
        if (a == b) {
            if (a == 0) return;
            if (word && getTransformationMethod() == null) {
                while (a > 0 && Character.isWhitespace(t.charAt(a - 1))) a--;
                while (a > 0 && !Character.isWhitespace(t.charAt(a - 1))) a--;
            } else {
                BreakIterator it = BreakIterator.getCharacterInstance();
                it.setText(t.toString());
                a = Math.max(0, it.preceding(a));
            }
        }
        t.delete(a, b);
        changed();
    }

    void move(int direction) {
        int at = getSelectionEnd();
        BreakIterator it = BreakIterator.getCharacterInstance();
        it.setText(getText().toString());
        int to = direction < 0 ? (at == 0 ? 0 : it.preceding(at)) : (at >= length() ? length() : it.following(at));
        setSelection(to == BreakIterator.DONE ? at : to);
        changed();
    }
}
