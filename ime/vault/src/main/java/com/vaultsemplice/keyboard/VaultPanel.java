package com.vaultsemplice.keyboard;

import android.annotation.SuppressLint;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.ImageDecoder;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.text.TextWatcher;
import android.text.format.Formatter;
import android.text.method.PasswordTransformationMethod;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

/**
 * Everything the lock opens: encrypting text, photos and files, opening vaults of every version, Vault QR
 * codes, contacts, keys and passwords. The same screen lives inside the keyboard and in the app.
 */
@SuppressLint("ViewConstructor")
public final class VaultPanel extends LinearLayout {
    /** What the surroundings of the panel can do. */
    public interface Host {
        boolean inKeyboard();

        /** Text can be written into the app in front. */
        boolean canInsert();

        /** Writes the text; replaceField = in place of everything the field held. */
        boolean insert(CharSequence text, boolean replaceField);

        /** The field has a send action the keyboard may press. */
        boolean canSend();

        void send();

        /** What is selected, or what the field holds. Null when there is nothing. */
        CharSequence fieldText();

        boolean acceptsImage(String mime);

        boolean insertImage(Uri uri, String mime, String label);

        /** Package of the app in front, null when unknown. */
        String app();

        /** The page changed: typing = the keys are needed. */
        void onPage(boolean typing);

        void openSettings();

        void close();
    }

    private static final ExecutorService WORK = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(null, r, "vault", 1024 * 1024);
        t.setPriority(Thread.NORM_PRIORITY - 1);
        return t;
    });
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final String MESSAGE_NAME = "message.txt";

    private final Host host;
    private final Ui ui;
    private final LinearLayout header, body, footer;
    private final ScrollView scroll;
    private final List<EditText> fields = new ArrayList<>();
    private final Deque<Runnable> history = new ArrayDeque<>();
    private Runnable page;
    private EditText active;
    private Runnable onEnter;
    private boolean typing;
    private long ticket;
    private int maxHeight = Integer.MAX_VALUE / 4, exactHeight = 600;

    // choices kept while moving between pages
    private People.Contact to;
    private String password = "";
    private int level;
    private int expiryHours, maxOpens;
    private boolean coreLock, stripPhoto = true, moreOptions;
    private String draft = "";
    private boolean draftFromField;

    public VaultPanel(Context c, Host host, boolean dark) {
        super(c);
        this.host = host;
        ui = new Ui(c, dark);
        setOrientation(VERTICAL);
        setBackgroundColor(ui.bg);
        setClickable(true);
        header = ui.row();
        header.setPadding(ui.dp(4), ui.dp(2), ui.dp(4), 0);
        addView(header, new LayoutParams(LayoutParams.MATCH_PARENT, ui.dp(46)));
        body = ui.column();
        body.setPadding(ui.dp(12), ui.dp(4), ui.dp(12), ui.dp(10));
        scroll = new ScrollView(c);
        scroll.addView(body);
        addView(scroll, new LayoutParams(LayoutParams.MATCH_PARENT, 0, 1));
        footer = ui.column();
        footer.setPadding(ui.dp(12), 0, ui.dp(12), ui.dp(8));
        addView(footer, new LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT));
        String last = host.app() == null ? null : Store.prefs(c).getString("last:" + host.app(), null);
        if (last != null) to = People.get(c).contact(last);
        password = to == null ? Store.remembered() : "";
    }

    // ------------------------------------------------------------------ surroundings

    /** Height limits inside the keyboard: at most max while typing, exactly full otherwise. */
    public void setHeights(int max, int full) {
        maxHeight = max;
        exactHeight = full;
        requestLayout();
    }

    @Override
    protected void onMeasure(int w, int h) {
        if (!host.inKeyboard()) {
            super.onMeasure(w, h);
            return;
        }
        if (!typing) {
            super.onMeasure(w, MeasureSpec.makeMeasureSpec(exactHeight, MeasureSpec.EXACTLY));
            return;
        }
        // as tall as the content, up to the limit
        int cw = MeasureSpec.getSize(w);
        int free = MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED);
        body.measure(MeasureSpec.makeMeasureSpec(cw, MeasureSpec.EXACTLY), free);
        footer.measure(MeasureSpec.makeMeasureSpec(cw, MeasureSpec.EXACTLY), free);
        int want = ui.dp(46) + body.getMeasuredHeight() + footer.getMeasuredHeight();
        super.onMeasure(w, MeasureSpec.makeMeasureSpec(Math.min(want, maxHeight), MeasureSpec.EXACTLY));
    }

    public boolean typing() {
        return typing;
    }

    /** A character or an emoji from the keys. Returns false when no field of the panel wants it. */
    public boolean type(CharSequence text) {
        if (!(active instanceof VaultField)) return typing;
        ((VaultField) active).type(text);
        return true;
    }

    public boolean backspace(boolean word) {
        if (!(active instanceof VaultField)) return typing;
        ((VaultField) active).backspace(word);
        return true;
    }

    public boolean moveCursor(int direction) {
        if (!(active instanceof VaultField)) return typing;
        ((VaultField) active).move(direction);
        return true;
    }

    public boolean enter() {
        if (active == null) return typing;
        if (multiLine(active)) return type("\n");
        int at = fields.indexOf(active);
        if (at >= 0 && at < fields.size() - 1) activate(fields.get(at + 1));
        else if (onEnter != null) onEnter.run();
        return true;
    }

    public boolean paste() {
        if (active == null) return typing;
        CharSequence t = clipText();
        if (t != null) type(t);
        return true;
    }

    /** The field being written starts a sentence: the keyboard shows capitals. */
    public boolean wantsCapital() {
        if (active == null || (active.getInputType() & InputType.TYPE_TEXT_FLAG_CAP_SENTENCES) == 0) return false;
        return android.text.TextUtils.getCapsMode(active.getText(), Math.max(0, active.getSelectionEnd()), android.text.TextUtils.CAP_MODE_SENTENCES) != 0;
    }

    /** One step back. False when the panel was already at its first page. */
    public boolean back() {
        ticket++;
        PickActivity.cancel();
        if (history.isEmpty()) return false;
        page = history.pop();
        page.run();
        return true;
    }

    /** Forgets everything on screen; called when the panel goes away. */
    public void destroy() {
        ticket++;
        PickActivity.cancel();
        for (EditText f : fields) f.getText().clear();
        fields.clear();
        active = null;
        body.removeAllViews();
        footer.removeAllViews();
        password = "";
        openPassword = "";
        newPassword = "";
        draft = "";
        input = null;
        file = null;
        history.clear();
    }

    // ------------------------------------------------------------------------ pages

    private void go(Runnable next) {
        if (page != null) history.push(page);
        page = next;
        next.run();
    }

    private void replace(Runnable next) {
        page = next;
        next.run();
    }

    private void home() {
        history.clear();
        page = this::showHome;
        showHome();
    }

    private void begin(String title, boolean typing) {
        ticket++;
        this.typing = typing;
        fields.clear();
        active = null;
        onEnter = null;
        header.removeAllViews();
        body.removeAllViews();
        footer.removeAllViews();
        scroll.scrollTo(0, 0);
        if (history.isEmpty()) header.addView(ui.icon(R.drawable.vk_lock, ui.accent, 20), ui.lp(ui.dp(20), ui.dp(20), 0, 12, 0, 6, 0));
        else header.addView(ui.iconButton(R.drawable.vk_back, T.t("Back", "Indietro"), v -> back()));
        TextView t = ui.label(title, 16, ui.text, true);
        t.setMaxLines(1);
        t.setEllipsize(android.text.TextUtils.TruncateAt.END);
        header.addView(t, ui.lp(0, LayoutParams.WRAP_CONTENT, 1, 4, 0, 4, 0));
        if (history.isEmpty()) header.addView(ui.iconButton(R.drawable.vk_settings, T.t("Settings", "Impostazioni"), v -> go(this::showSettings)));
        if (host.inKeyboard()) header.addView(ui.iconButton(R.drawable.vk_close, T.t("Close", "Chiudi"), v -> host.close()));
        host.onPage(typing);
    }

    private void add(View v) {
        body.addView(v, ui.wide(body.getChildCount() == 0 ? 0 : 8));
    }

    private void title(String text) {
        body.addView(ui.label(text, 13, ui.muted, true), ui.lp(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT, 0, 2, body.getChildCount() == 0 ? 0 : 12, 2, 0));
    }

    private void note(String text) {
        TextView t = ui.label(text, 13, ui.muted, false);
        t.setLineSpacing(0, 1.1f);
        body.addView(t, ui.lp(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT, 0, 2, 8, 2, 0));
    }

    /** Result of the last action, read aloud by TalkBack too. */
    private void status(String text, boolean bad) {
        View old = footer.findViewWithTag("status");
        if (old != null) footer.removeView(old);
        TextView t = ui.label(text, 14, bad ? ui.bad : ui.ok, true);
        t.setTag("status");
        t.setPadding(ui.dp(2), ui.dp(4), ui.dp(2), ui.dp(6));
        t.setAccessibilityLiveRegion(ACCESSIBILITY_LIVE_REGION_POLITE);
        footer.addView(t, 0);
        if (bad) performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
    }

    // ------------------------------------------------------------------------ fields

    private static final int MESSAGE = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES;
    private static final int PLAIN = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
    private static final int NAME = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES;
    private static final int PASSWORD = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD;

    private static boolean multiLine(EditText f) {
        return (f.getInputType() & InputType.TYPE_TEXT_FLAG_MULTI_LINE) != 0;
    }

    private EditText field(String hint, int inputType, String value) {
        EditText f;
        if (host.inKeyboard()) f = new VaultField(getContext(), ui.accent, this::activate);
        else {
            f = new EditText(getContext());
            f.setOnFocusChangeListener((v, on) -> { if (on) active = (EditText) v; });
        }
        boolean multi = (inputType & InputType.TYPE_TEXT_FLAG_MULTI_LINE) != 0;
        f.setSingleLine(!multi);
        f.setInputType(inputType);
        f.setTextSize(16);
        f.setTextColor(ui.text);
        f.setHintTextColor(ui.muted);
        f.setHint(hint);
        f.setBackground(ui.fieldBackground());
        f.setPadding(ui.dp(14), ui.dp(11), ui.dp(14), ui.dp(11));
        f.setMinHeight(ui.dp(48));
        // nothing typed here may be learned or suggested elsewhere
        int ime = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING | EditorInfo.IME_FLAG_NO_EXTRACT_UI;
        f.setImeOptions(multi ? ime : ime | EditorInfo.IME_ACTION_DONE);
        if (!multi && !host.inKeyboard()) f.setOnEditorActionListener((v, a, e) -> enter());
        f.setImportantForAutofill(IMPORTANT_FOR_AUTOFILL_NO);
        f.setSaveEnabled(false);
        f.setFilters(new InputFilter[] {new InputFilter.LengthFilter(400_000)});
        f.setText(value);
        f.setSelection(f.length());
        fields.add(f);
        return f;
    }

    private void activate(EditText f) {
        for (EditText x : fields) if (x instanceof VaultField) ((VaultField) x).setActive(x == f);
        active = f;
        if (f instanceof VaultField) host.onPage(typing);
        else f.requestFocus();
    }

    private static void watch(EditText f, Consumer<String> then) {
        f.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void afterTextChanged(Editable e) { then.accept(e.toString()); }
        });
    }

    /** Password field with "show" and, for new passwords, "make one for me" and a strength line. */
    private EditText passwordField(String hint, String value, boolean isNew, int min, Consumer<String> then) {
        EditText f = field(hint, PASSWORD, value);
        f.setTransformationMethod(PasswordTransformationMethod.getInstance());
        f.setTypeface(Typeface.DEFAULT);
        f.setPadding(ui.dp(14), ui.dp(11), ui.dp(isNew ? 92 : 48), ui.dp(11));
        FrameLayout box = new FrameLayout(getContext());
        box.addView(f, new FrameLayout.LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT));
        LinearLayout tools = ui.row();
        if (isNew) tools.addView(ui.iconButton(R.drawable.vk_refresh, T.t("Create a strong password", "Crea una password sicura"), v -> {
            f.setText(Vaults.password(20, true));
            f.setTransformationMethod(null);
            f.setSelection(f.length());
        }));
        ImageView eye = ui.iconButton(R.drawable.vk_eye, T.t("Show or hide the password", "Mostra o nascondi la password"), null);
        eye.setOnClickListener(v -> {
            int at = f.getSelectionEnd();
            f.setTransformationMethod(f.getTransformationMethod() == null ? PasswordTransformationMethod.getInstance() : null);
            f.setSelection(Math.max(0, Math.min(at, f.length())));
        });
        tools.addView(eye);
        box.addView(tools, new FrameLayout.LayoutParams(LayoutParams.WRAP_CONTENT, LayoutParams.WRAP_CONTENT, Gravity.END | Gravity.CENTER_VERTICAL));
        add(box);
        TextView meter = isNew ? ui.label("", 12, ui.muted, true) : null;
        if (meter != null) body.addView(meter, ui.lp(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT, 0, 4, 3, 0, 0));
        Consumer<String> update = p -> {
            if (meter != null) {
                int s = p.isEmpty() ? -1 : Vaults.strength(p, min);
                meter.setText(s < 0 ? T.t("At least " + min + " characters", "Almeno " + min + " caratteri")
                    : s == 0 ? T.t("Too short: at least " + min + " characters", "Troppo corta: almeno " + min + " caratteri")
                    : s == 1 ? T.t("Weak password", "Password debole")
                    : s == 2 ? T.t("Fair password", "Password discreta") : T.t("Strong password", "Password forte"));
                meter.setTextColor(s < 0 || s == 2 ? ui.muted : s <= 1 ? ui.bad : ui.ok);
            }
            then.accept(p);
        };
        watch(f, update);
        update.accept(value);
        return f;
    }

    // ------------------------------------------------------------------ background work

    private interface Done<R> {
        void run(R result);
    }

    /** Runs the work away from the screen; the page it started from must still be there when it ends. */
    private <R> void work(String label, Callable<R> job, Done<R> done, Runnable retry) {
        begin(label, false);
        LinearLayout box = ui.column();
        box.setGravity(Gravity.CENTER);
        ProgressBar p = new ProgressBar(getContext());
        p.setIndeterminateTintList(android.content.res.ColorStateList.valueOf(ui.accent));
        box.addView(p, new LayoutParams(ui.dp(44), ui.dp(44)));
        TextView t = ui.label(T.t("Everything happens on this phone.", "Tutto avviene su questo telefono."), 13, ui.muted, false);
        t.setPadding(0, ui.dp(14), 0, 0);
        box.addView(t);
        body.addView(box, ui.lp(LayoutParams.MATCH_PARENT, ui.dp(150), 0, 0, 0, 0, 0));
        long mine = ++ticket;
        WORK.execute(() -> {
            R result = null;
            Throwable error = null;
            try {
                result = job.call();
            } catch (Exception | OutOfMemoryError e) {
                error = e;
            }
            R r = result;
            Throwable e = error;
            MAIN.post(() -> {
                if (mine != ticket) return;
                if (e == null) {
                    quiet = false;
                    done.run(r);
                } else {
                    // the password kept from before was only a guess: no error if it is another one
                    boolean guess = quiet && T.error(e).equals(T.error(new VaultException("auth", "")));
                    quiet = false;
                    if (guess) openPassword = "";
                    retry.run();
                    if (!guess) status(T.error(e), true);
                }
            });
        });
    }

    // --------------------------------------------------------------------- clipboard

    private static ClipData.Item clip(Context c) {
        try {
            ClipData d = ((ClipboardManager) c.getSystemService(Context.CLIPBOARD_SERVICE)).getPrimaryClip();
            return d == null || d.getItemCount() == 0 ? null : d.getItemAt(0);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private CharSequence clipText() {
        ClipData.Item i = clip(getContext());
        CharSequence t = i == null ? null : i.getText();
        return t == null || t.toString().trim().isEmpty() ? null : t;
    }

    private Uri clipUri() {
        ClipData.Item i = clip(getContext());
        Uri u = i == null ? null : i.getUri();
        return u != null && "content".equals(u.getScheme()) ? u : null;
    }

    /** Something encrypted, or a key, is in the clipboard: the lock in the strip lights up. */
    public static boolean clipboardHasVault(Context c) {
        try {
            ClipDescription d = ((ClipboardManager) c.getSystemService(Context.CLIPBOARD_SERVICE)).getPrimaryClipDescription();
            if (d == null || !d.hasMimeType("text/*")) return false;
        } catch (RuntimeException e) {
            return false;
        }
        ClipData.Item i = clip(c);
        CharSequence t = i == null ? null : i.getText();
        return t != null && t.length() < 500_000 && Vaults.find(t) != null;
    }

    // ------------------------------------------------------------------------- entries

    public void start() {
        home();
    }

    public void startEncryptText(String text, boolean fromField) {
        home();
        draft = text;
        draftFromField = fromField;
        go(this::showText);
    }

    /** Straight to what the clipboard holds: the lock in the strip said "Open". */
    public void startClipboard() {
        home();
        CharSequence t = clipText();
        String v = t == null ? null : Vaults.find(t);
        if (v != null) openInput(v.getBytes(StandardCharsets.UTF_8), null);
    }

    /** A file chooser or the camera is open for a panel. */
    public static boolean picking() {
        return PickActivity.waiting();
    }

    /** True for a moment after the chooser closed. */
    public static boolean justPicked() {
        return PickActivity.justClosed();
    }

    /** Files handed to other apps are kept for an hour at most. */
    public static void cleanFiles(Context c) {
        Context app = c.getApplicationContext();
        WORK.execute(() -> OutProvider.clean(app, 60 * 60 * 1000L));
    }

    public static void forgetSession() {
        Store.forget();
    }

    void startWith(Source s) {
        home();
        receive(s);
    }

    public void startOpen(String vault) {
        home();
        openInput(vault.getBytes(StandardCharsets.UTF_8), null);
    }

    public void startPeople() {
        home();
        go(this::showPeople);
    }

    public void startQr() {
        home();
        go(this::showQr);
    }

    // ---------------------------------------------------------------------------- home

    private void showHome() {
        begin("Vault", false);
        clipCard(false);
        LinearLayout grid = ui.column();
        View[] items = {
            tile(R.drawable.vk_message, T.t("Encrypt text", "Cifra testo"), this::composeFromField),
            tile(R.drawable.vk_unlock, T.t("Decrypt", "Decifra"), () -> go(this::showOpen)),
            tile(R.drawable.vk_qr, "QR code", () -> go(this::showQr)),
            tile(R.drawable.vk_file, T.t("Encrypt file", "Cifra file"), () -> pick(PickActivity.FILE, this::encryptSource)),
            tile(R.drawable.vk_image, T.t("Encrypt photo", "Cifra foto"), () -> pick(PickActivity.IMAGE, this::encryptSource)),
            tile(R.drawable.vk_camera, T.t("Shoot and encrypt", "Scatta e cifra"), () -> pick(PickActivity.CAMERA, this::encryptSource)),
            tile(R.drawable.vk_people, T.t("Contacts, keys", "Contatti, chiavi"), () -> go(this::showPeople)),
            tile(R.drawable.vk_key, "Password", () -> go(this::showGenerator)),
            tile(R.drawable.vk_scan, T.t("Read a QR", "Leggi un QR"), () -> go(this::showScan)),
        };
        for (int i = 0; i < items.length; i += 3) {
            LinearLayout r = ui.row();
            for (int j = i; j < i + 3; j++) r.addView(items[j], ui.lp(0, ui.dp(78), 1, j == i ? 0 : 8, 0, 0, 0));
            grid.addView(r, ui.wide(i == 0 ? 0 : 8));
        }
        add(grid);
    }

    private View tile(int icon, String label, Runnable click) {
        LinearLayout t = ui.column();
        t.setGravity(Gravity.CENTER);
        t.setPadding(ui.dp(4), ui.dp(6), ui.dp(4), ui.dp(6));
        t.setBackground(ui.press(ui.card, 18, ui.stroke));
        t.addView(ui.icon(icon, ui.accent, 24));
        TextView l = ui.label(label, 13, ui.text, true);
        l.setGravity(Gravity.CENTER);
        l.setMaxLines(2);
        l.setPadding(0, ui.dp(6), 0, 0);
        t.addView(l);
        tap(t, label, click);
        return t;
    }

    private static void tap(View v, String description, Runnable click) {
        v.setClickable(true);
        v.setFocusable(true);
        v.setContentDescription(description);
        v.setOnClickListener(x -> click.run());
    }

    /** What is in the clipboard and the one thing to do with it. */
    private void clipCard(boolean onlyVault) {
        Uri uri = onlyVault ? null : clipUri();
        CharSequence text = uri == null ? clipText() : null;
        if (uri == null && text == null) return;
        String vault = text == null || text.length() > 2_000_000 ? null : Vaults.find(text);
        if (onlyVault && vault == null) return;
        boolean key = vault != null && Vaults.kind(vault.getBytes(StandardCharsets.UTF_8)).equals("public-key");
        String what = uri != null ? T.t("File in the clipboard", "File negli appunti")
            : key ? T.t("Someone's key in the clipboard", "Chiave di un contatto negli appunti")
            : vault != null ? T.t("Encrypted content in the clipboard", "Contenuto cifrato negli appunti")
            : T.t("Text in the clipboard", "Testo negli appunti");
        String act = uri != null ? T.t("Encrypt it", "Cifra") : key ? T.t("Add to contacts", "Aggiungi ai contatti") : vault != null ? T.t("Open it", "Aprilo") : T.t("Encrypt it", "Cifralo");
        LinearLayout c = ui.row();
        c.setBackground(ui.press(ui.soft, 18, 0));
        c.setPadding(ui.dp(12), ui.dp(9), ui.dp(12), ui.dp(9));
        FrameLayout pic = new FrameLayout(getContext());
        ImageView icon = ui.icon(key ? R.drawable.vk_people : vault != null ? R.drawable.vk_unlock : uri != null ? R.drawable.vk_image : R.drawable.vk_paste, ui.accent, 24);
        pic.addView(icon, new FrameLayout.LayoutParams(ui.dp(24), ui.dp(24), Gravity.CENTER));
        c.addView(pic, ui.lp(ui.dp(44), ui.dp(44), 0, 0, 0, 10, 0));
        LinearLayout words = ui.column();
        TextView one = ui.label(what, 13, ui.muted, false);
        words.addView(one);
        words.addView(ui.label(act, 16, ui.text, true));
        c.addView(words, ui.lp(0, LayoutParams.WRAP_CONTENT, 1, 0, 0, 0, 0));
        tap(c, what + ". " + act, uri != null ? () -> readClip(uri) : vault != null ? () -> openInput(vault.getBytes(StandardCharsets.UTF_8), null) : () -> {
            draft = text.toString();
            draftFromField = false;
            go(this::showText);
        });
        add(c);
        if (uri == null) return;
        // the small picture arrives a moment later
        long mine = ticket;
        Context x = getContext();
        WORK.execute(() -> {
            Bitmap small;
            try {
                String m = x.getContentResolver().getType(uri);
                if (m == null || !m.startsWith("image/")) return;
                small = thumbnail(ImageDecoder.createSource(x.getContentResolver(), uri), ui.dp(88));
            } catch (Exception | OutOfMemoryError ignored) {
                return; // the card stays with its icon
            }
            MAIN.post(() -> {
                if (mine != ticket) return;
                one.setText(T.t("Image in the clipboard", "Immagine negli appunti"));
                icon.setImageTintList(null);
                icon.setImageBitmap(small);
                icon.setScaleType(ImageView.ScaleType.CENTER_CROP);
                icon.setLayoutParams(new FrameLayout.LayoutParams(ui.dp(44), ui.dp(44)));
                icon.setBackground(ui.round(ui.card, 10, 0));
                icon.setClipToOutline(true);
            });
        });
    }

    private void readClip(Uri uri) {
        work(T.t("Reading the clipboard", "Lettura degli appunti"), () -> Source.read(getContext(), uri), this::receive, this::home);
    }

    private static Bitmap thumbnail(ImageDecoder.Source s, int side) throws java.io.IOException {
        return ImageDecoder.decodeBitmap(s, (d, info, src) -> {
            int w = info.getSize().getWidth(), h = info.getSize().getHeight();
            float k = Math.min(1f, (float) side / Math.min(w, h));
            // very long pictures: both sides stay within what a screen can show
            k = Math.min(k, 4096f / Math.max(w, h));
            d.setTargetSize(Math.max(1, Math.round(w * k)), Math.max(1, Math.round(h * k)));
            d.setAllocator(ImageDecoder.ALLOCATOR_SOFTWARE);
        });
    }

    private void pick(int mode, Consumer<Source> then) {
        try {
            PickActivity.ask(getContext(), mode, s -> {
                if (s != null) then.accept(s);
            });
        } catch (RuntimeException e) {
            PickActivity.cancel();
            status(T.t("The file chooser did not open.", "La scelta del file non si è aperta."), true);
        }
    }

    /** A file from anywhere: a vault is opened, anything else is encrypted. */
    private void receive(Source s) {
        String kind = Vaults.kind(s.bytes);
        if (kind.equals("unknown") || kind.equals("qr") && s.bytes.length > 4000) encryptSource(s);
        else openInput(s.bytes, s);
    }

    // ---------------------------------------------------------------- encrypting text

    private void composeFromField() {
        CharSequence t = host.fieldText();
        if (t != null && !t.toString().trim().isEmpty() && Vaults.find(t) == null) {
            draft = t.toString();
            draftFromField = true;
        } else if (draftFromField) {
            draft = "";
            draftFromField = false;
        }
        go(this::showText);
    }

    private void showText() {
        begin(T.t("Encrypt text", "Cifra testo"), true);
        EditText m = field(T.t("Message to encrypt", "Messaggio da cifrare"), MESSAGE, draft);
        watch(m, s -> draft = s);
        add(m);
        recipients(this::showText, Vaults.MIN_TEXT_PASSWORD);
        options(this::showText, false);
        if (host.canInsert()) {
            onEnter = () -> encryptText(1);
            footer.addView(ui.buttons(ui.button(R.drawable.vk_lock, T.t("Encrypt and insert", "Cifra e inserisci"), true, onEnter),
                host.canSend() ? ui.button(R.drawable.vk_send, T.t("Encrypt and send", "Cifra e invia"), false, () -> encryptText(2))
                    : ui.button(R.drawable.vk_copy, T.t("Encrypt and copy", "Cifra e copia"), false, () -> encryptText(0))));
        } else {
            onEnter = () -> encryptText(0);
            footer.addView(ui.buttons(ui.button(R.drawable.vk_copy, T.t("Encrypt and copy", "Cifra e copia"), true, onEnter),
                ui.button(R.drawable.vk_share, T.t("Encrypt and share", "Cifra e condividi"), false, () -> encryptText(3))));
        }
        activate(draft.isEmpty() || fields.size() == 1 || !password.isEmpty() ? m : fields.get(1));
    }

    /** 0 copy, 1 insert, 2 insert and send, 3 share. */
    private void encryptText(int then) {
        String text = draft;
        if (text.trim().isEmpty()) {
            status(T.t("Write a message first.", "Scrivi prima un messaggio."), true);
            return;
        }
        Seal seal = seal(Vaults.MIN_TEXT_PASSWORD);
        if (seal == null) return;
        boolean replaceField = draftFromField;
        work(T.t("Encrypting", "Cifratura in corso"), () -> Sealed.armor(seal.run(text.getBytes(StandardCharsets.UTF_8), MESSAGE_NAME, "text/plain")), out -> {
            draft = "";
            draftFromField = false;
            String done;
            boolean bad = false;
            if (then == 1 || then == 2) {
                if (host.insert(out, replaceField)) {
                    if (then == 2) host.send();
                    done = then == 2 ? T.t("Encrypted message sent", "Messaggio cifrato inviato") : T.t("Encrypted message inserted: now send it", "Messaggio cifrato inserito: ora invialo");
                } else {
                    Store.copy(getContext(), out, false);
                    done = T.t("The app did not accept it: it is in the clipboard", "L'app non lo ha accettato: è negli appunti");
                    bad = true;
                }
            } else if (then == 3) {
                shareText(out);
                done = T.t("Encrypted", "Cifrato");
            } else {
                Store.copy(getContext(), out, false);
                done = T.t("Encrypted message copied", "Messaggio cifrato copiato");
            }
            // the page stays open for the next message of the conversation
            showText();
            status(done, bad);
        }, this::showText);
    }

    // ------------------------------------------------------------------- recipients

    private interface Seal {
        byte[] run(byte[] data, String name, String mime) throws Exception;
    }

    /** Password or contact, as chips; the password field only when it is needed. */
    private void recipients(Runnable again, int min) {
        List<View> chips = new ArrayList<>();
        chips.add(ui.chip(T.t("With a password", "Con password"), to == null, () -> { to = null; again.run(); }));
        for (People.Contact c : People.get(getContext()).contacts) chips.add(ui.chip(c.name, to == c, () -> { to = c; again.run(); }));
        View plus = ui.chip("+", false, () -> go(this::showPeople));
        plus.setContentDescription(T.t("Add a contact", "Aggiungi un contatto"));
        chips.add(plus);
        add(ui.chips(chips.toArray(new View[0])));
        if (to == null) {
            if (password.isEmpty()) password = Store.remembered();
            passwordField("Password", password, true, min, p -> password = p);
        } else {
            note(to.hasKey() ? T.t("Only " + to.name + " can open it, with their private key.", "Lo può aprire solo " + to.name + ", con la sua chiave privata.")
                : T.t("With the password you share with " + to.name + ".", "Con la password che condividi con " + to.name + "."));
        }
    }

    private void options(Runnable again, boolean isFile) {
        if (to != null && to.hasKey()) return;
        if (!moreOptions) {
            boolean changed = level != 0 || expiryHours != 0 || maxOpens != 0 || isFile && coreLock;
            TextView t = ui.label(T.t("Options: strength, expiry, opens", "Opzioni: forza, scadenza, aperture") + (changed ? T.t(" (changed)", " (modificate)") : ""), 13, ui.accent, true);
            t.setPadding(ui.dp(2), ui.dp(10), ui.dp(2), ui.dp(6));
            t.setOnClickListener(v -> { moreOptions = true; again.run(); });
            add(t);
            return;
        }
        if (isFile && to == null) {
            add(ui.toggle(T.t("Core Lock: 50 to 1000 layers and a recovery document to keep apart", "Core Lock: da 50 a 1000 strati e un documento di recupero da tenere a parte"), coreLock, v -> { coreLock = v; again.run(); }));
            if (coreLock) return;
        }
        title(T.t("Strength against guessing", "Forza contro chi prova le password"));
        String[] names = {"Standard", T.t("High", "Alta"), T.t("Maximum", "Massima")};
        View[] l = new View[3];
        for (int i = 0; i < 3; i++) { int k = i; l[i] = ui.chip(names[i], level == i, () -> { level = k; again.run(); }); }
        add(ui.chips(l));
        title(T.t("Expires", "Scade"));
        int[] hours = {0, 1, 6, 24};
        String[] hn = {T.t("Never", "Mai"), T.t("In 1 hour", "Fra 1 ora"), T.t("In 6 hours", "Fra 6 ore"), T.t("In 1 day", "Fra 1 giorno")};
        View[] e = new View[4];
        for (int i = 0; i < 4; i++) { int k = hours[i]; e[i] = ui.chip(hn[i], expiryHours == k, () -> { expiryHours = k; again.run(); }); }
        add(ui.chips(e));
        title(T.t("Opens on each device", "Aperture per dispositivo"));
        int[] opens = {0, 1, 3, 10};
        View[] o = new View[4];
        for (int i = 0; i < 4; i++) { int k = opens[i]; o[i] = ui.chip(k == 0 ? T.t("No limit", "Senza limite") : String.valueOf(k), maxOpens == k, () -> { maxOpens = k; again.run(); }); }
        add(ui.chips(o));
    }

    /** The encryption chosen on the page, or null (with the reason shown) when something is missing. */
    private Seal seal(int min) {
        Context c = getContext();
        if (host.app() != null) Store.prefs(c).edit().putString("last:" + host.app(), to == null ? "" : to.id).apply();
        if (to != null && to.hasKey()) {
            String pub = to.pub;
            return (data, name, mime) -> PqCrypto.encrypt(data, name, mime, PqCrypto.importPublicKey(pub));
        }
        String p = password;
        if (to != null) {
            p = Secrets.open(to.secret);
            if (p == null) {
                status(T.t("The saved password is not on this phone any more: add the contact again.", "La password salvata non è più su questo telefono: aggiungi di nuovo il contatto."), true);
                return null;
            }
        } else if (p.codePointCount(0, p.length()) < min) {
            status(T.t("The password must have at least " + min + " characters.", "La password deve avere almeno " + min + " caratteri."), true);
            return null;
        } else Store.remember(c, p);
        String pass = p, lv = VaultCrypto.LEVELS[level];
        String expiry = expiryHours == 0 ? null : Instant.now().plusSeconds(expiryHours * 3600L).toString();
        int opens = maxOpens;
        return (data, name, mime) -> VaultCrypto.encryptWithMeta(data, name, mime, pass, lv, expiry, opens).vault;
    }

    // --------------------------------------------------------------- encrypting files

    private Source file;
    private Bitmap filePicture;

    private void encryptSource(Source s) {
        file = s;
        filePicture = null;
        if (s.isImage()) {
            try {
                filePicture = thumbnail(ImageDecoder.createSource(ByteBuffer.wrap(s.bytes)), ui.dp(120));
            } catch (Exception | OutOfMemoryError ignored) {
                // shown without a preview
            }
        }
        go(this::showFile);
    }

    private void fileCard(String name, String line, Bitmap picture) {
        LinearLayout c = ui.row();
        c.setBackground(ui.round(ui.card, 18, ui.stroke));
        c.setPadding(ui.dp(10), ui.dp(10), ui.dp(12), ui.dp(10));
        if (picture != null) {
            ImageView p = new ImageView(getContext());
            p.setImageBitmap(picture);
            p.setScaleType(ImageView.ScaleType.CENTER_CROP);
            p.setBackground(ui.round(ui.bg, 12, 0));
            p.setClipToOutline(true);
            c.addView(p, ui.lp(ui.dp(56), ui.dp(56), 0, 0, 0, 12, 0));
        } else c.addView(ui.icon(R.drawable.vk_file, ui.accent, 26), ui.lp(ui.dp(26), ui.dp(26), 0, 6, 6, 12, 6));
        LinearLayout w = ui.column();
        TextView n = ui.label(name, 15, ui.text, true);
        n.setMaxLines(2);
        n.setEllipsize(android.text.TextUtils.TruncateAt.END);
        w.addView(n);
        w.addView(ui.label(line, 13, ui.muted, false));
        c.addView(w, ui.lp(0, LayoutParams.WRAP_CONTENT, 1, 0, 0, 0, 0));
        add(c);
    }

    private String size(Source s) {
        return Formatter.formatShortFileSize(getContext(), s.bytes.length);
    }

    private void showFile() {
        Source s = file;
        if (s == null) {
            home();
            return;
        }
        begin(s.isImage() ? T.t("Encrypt photo", "Cifra foto") : T.t("Encrypt file", "Cifra file"), to == null);
        fileCard(s.name, size(s), filePicture);
        recipients(this::showFile, 10);
        if (Vaults.isJpeg(s.bytes)) add(ui.toggle(T.t("Remove place, date and camera from the photo", "Togli dalla foto luogo, data e fotocamera"), stripPhoto, v -> stripPhoto = v));
        options(this::showFile, true);
        onEnter = this::encryptFile;
        footer.addView(ui.button(R.drawable.vk_lock, T.t("Encrypt", "Cifra"), true, onEnter));
        if (!fields.isEmpty()) activate(fields.get(0));
    }

    private void encryptFile() {
        Source s = file;
        Seal seal = seal(10);
        if (seal == null) return;
        boolean strip = stripPhoto && Vaults.isJpeg(s.bytes);
        boolean core = coreLock && to == null;
        String pass = password;
        work(T.t("Encrypting", "Cifratura in corso"), () -> {
            byte[] data = strip ? Vaults.stripPhoto(s.bytes) : s.bytes;
            List<Source> out = new ArrayList<>();
            if (core) {
                CoreLock.Result r = CoreLock.encrypt(data, s.name, s.mime, pass, null);
                out.add(new Source(s.name + ".vault", null, r.container));
                out.add(new Source(s.name + ".vsrecap", null, r.recap.getBytes(StandardCharsets.UTF_8)));
            } else out.add(new Source(s.name + ".vault", null, seal.run(data, s.name, s.mime)));
            return out;
        }, out -> {
            file = null;
            filePicture = null;
            replace(() -> showVaultFile(out));
        }, this::showFile);
    }

    private void showVaultFile(List<Source> out) {
        begin(T.t("Vault ready", "Vault pronto"), false);
        Source v = out.get(0);
        fileCard(v.name, size(v) + " · " + T.t("encrypted", "cifrato"), null);
        fileActions(v);
        if (out.size() > 1) {
            title(T.t("Recovery document", "Documento di recupero"));
            note(T.t("Without this document the vault cannot be opened. Keep it, or send it, somewhere else than the vault.",
                "Senza questo documento il vault non si apre. Conservalo, o mandalo, in un posto diverso dal vault."));
            fileActions(out.get(1));
        }
    }

    private void fileActions(Source s) {
        String app = appName();
        if (app != null) add(ui.button(R.drawable.vk_send, T.t("Send with " + app, "Invia con " + app), true, () -> shareFile(s, host.app())));
        add(ui.buttons(ui.button(R.drawable.vk_save, T.t("Save", "Salva"), false, () -> saveFile(s)), ui.button(R.drawable.vk_share, T.t("Share", "Condividi"), app == null, () -> shareFile(s, null))));
    }

    /** Name of the app in front when it can receive a file. */
    private String appName() {
        String p = host.app();
        if (p == null || p.equals(getContext().getPackageName())) return null;
        android.content.pm.PackageManager m = getContext().getPackageManager();
        try {
            if (m.queryIntentActivities(new Intent(Intent.ACTION_SEND).setType("application/octet-stream").setPackage(p), 0).isEmpty()) return null;
            return m.getApplicationLabel(m.getApplicationInfo(p, 0)).toString();
        } catch (Exception e) {
            return null;
        }
    }

    private void saveFile(Source s) {
        long mine = ticket;
        Context c = getContext();
        WORK.execute(() -> {
            boolean ok = true;
            try {
                Store.save(c, s.name, s.mime, s.bytes);
            } catch (Exception e) {
                ok = false;
            }
            boolean done = ok;
            MAIN.post(() -> {
                if (mine == ticket) status(done ? T.t("Saved in Download / Vault Semplice", "Salvato in Download / Vault Semplice") : T.t("Not saved: the Download folder did not accept the file.", "Non salvato: la cartella Download non ha accettato il file."), !done);
            });
        });
    }

    private void shareFile(Source s, String pkg) {
        try {
            Uri u = OutProvider.put(getContext(), s.name, s.bytes);
            Intent i = new Intent(Intent.ACTION_SEND).setType(s.isImage() ? s.mime : "application/octet-stream").putExtra(Intent.EXTRA_STREAM, u).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            i.setClipData(ClipData.newRawUri("", u));
            if (pkg != null) i.setPackage(pkg);
            else i = Intent.createChooser(i, null).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            getContext().startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        } catch (Exception e) {
            status(T.t("The other app did not open.", "L'altra app non si è aperta."), true);
        }
    }

    private void shareText(String text) {
        try {
            getContext().startActivity(Intent.createChooser(new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text), null).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        } catch (RuntimeException e) {
            status(T.t("The other app did not open.", "L'altra app non si è aperta."), true);
        }
    }

    // ----------------------------------------------------------------------- opening

    private byte[] input;
    private Source inputFile;
    private String inputKind = "";
    private Source recap;
    private String openPassword = "";
    private boolean rememberKey, triedSaved, quiet;

    private void showOpen() {
        begin(T.t("Decrypt", "Decifra"), false);
        clipCard(true);
        CharSequence f = host.fieldText();
        String inField = f == null ? null : Vaults.find(f);
        if (inField != null) add(ui.button(R.drawable.vk_message, T.t("Open what is in the text field", "Apri quello che c'è nel campo"), false, () -> openInput(inField.getBytes(StandardCharsets.UTF_8), null)));
        add(ui.button(R.drawable.vk_file, T.t("Choose a .vault file", "Scegli un file .vault"), true, () -> pick(PickActivity.FILE, s -> openInput(s.bytes, s))));
        add(ui.button(R.drawable.vk_qr, T.t("Read a Vault QR", "Leggi un Vault QR"), false, () -> go(this::showScan)));
        note(T.t("In a chat, press and hold the encrypted message, copy it, then come back here.", "In una chat tieni premuto il messaggio cifrato, copialo e torna qui."));
    }

    private void openInput(byte[] bytes, Source from) {
        input = bytes;
        inputFile = from;
        inputKind = Vaults.kind(bytes);
        recap = null;
        openPassword = "";
        triedSaved = false;
        String text = inputKind.endsWith("-key") ? new String(bytes, StandardCharsets.UTF_8) : null;
        switch (inputKind) {
            case "public-key" -> go(() -> showAddKey(text));
            case "private-key" -> go(() -> showImportPrivate(text));
            case "core-recap" -> go(() -> message(T.t("Recovery document", "Documento di recupero"),
                T.t("This is the recovery document of a Core Lock vault. Open the .vault file first: the document is asked for afterwards.", "Questo è il documento di recupero di un vault Core Lock. Apri prima il file .vault: il documento viene chiesto dopo.")));
            case "unknown" -> go(() -> message(T.t("Not a vault", "Non è un vault"),
                T.t("There is nothing encrypted by Vault Semplice in this content.", "In questo contenuto non c'è niente di cifrato con Vault Semplice.")));
            default -> go(this::showUnlock);
        }
    }

    private void message(String title, String text) {
        begin(title, false);
        note(text);
        footer.addView(ui.button(R.drawable.vk_back, T.t("Back", "Indietro"), false, this::back));
    }

    private boolean recapWithPassword() {
        return recap != null && CoreLock.recapNeedsPassword(new String(recap.bytes, StandardCharsets.UTF_8));
    }

    private void showUnlock() {
        boolean pq = inputKind.equals("post-quantum"), core = inputKind.equals("core-lock");
        People people = People.get(getContext());
        String title = inputKind.equals("qr") ? "Vault QR" : pq ? T.t("Vault for your key", "Vault per la tua chiave") : core ? "Core Lock" : T.t("Open the vault", "Apri il vault");
        if (input == null) {
            home();
            return;
        }
        if (pq && people.keys.isEmpty()) {
            begin(title, false);
            note(T.t("This vault is encrypted for a private key and this keyboard has none. Import your .vspriv file to open it.", "Questo vault è cifrato per una chiave privata e in questa tastiera non ce n'è nessuna. Importa il tuo file .vspriv per aprirlo."));
            footer.addView(ui.button(R.drawable.vk_key, T.t("Import a private key", "Importa una chiave privata"), true, () -> pick(PickActivity.FILE, this::importPicked)));
            return;
        }
        boolean needRecap = core && recap == null, needsPassword = !needRecap && (!core || recapWithPassword());
        begin(title, needsPassword);
        if (inputFile != null) fileCard(inputFile.name, size(inputFile), null);
        if (needRecap) {
            note(T.t("This vault opens with its recovery document (.vsrecap or .txt).", "Questo vault si apre con il suo documento di recupero (.vsrecap o .txt)."));
            footer.addView(ui.button(R.drawable.vk_file, T.t("Choose the recovery document", "Scegli il documento di recupero"), true, () -> pick(PickActivity.FILE, s -> {
                recap = s;
                showUnlock();
            })));
            return;
        }
        boolean saved = false;
        if (needsPassword) {
            String kept = Store.remembered();
            if (!pq && !core && !triedSaved && openPassword.isEmpty() && !kept.isEmpty()) {
                triedSaved = true;
                quiet = true;
                unlock(kept);
                return;
            }
            activate(passwordField(pq ? T.t("Password of your key", "Password della tua chiave") : core ? T.t("Password of the document", "Password del documento") : "Password", openPassword, false, 0, p -> openPassword = p));
            if (pq) {
                for (People.OwnKey k : people.keys) if (!k.secret.isEmpty()) saved = true;
                add(ui.toggle(T.t("Remember it on this phone", "Ricordala su questo telefono"), rememberKey, v -> rememberKey = v));
            } else if (!core) {
                List<View> chips = new ArrayList<>();
                for (People.Contact c : people.contacts) if (!c.hasKey()) chips.add(ui.chip(c.name, false, () -> {
                    String p = Secrets.open(c.secret);
                    if (p == null) {
                        status(T.t("The saved password is not on this phone any more.", "La password salvata non è più su questo telefono."), true);
                        return;
                    }
                    to = c;
                    unlock(p);
                }));
                if (!chips.isEmpty()) {
                    title(T.t("Password shared with", "Password condivisa con"));
                    add(ui.chips(chips.toArray(new View[0])));
                }
            }
        }
        onEnter = () -> unlock(openPassword);
        footer.addView(ui.button(R.drawable.vk_unlock, T.t("Open", "Apri"), true, onEnter));
        if (saved && !triedSaved) {
            triedSaved = true;
            unlock(null);
        }
    }

    private void importPicked(Source s) {
        if (Vaults.kind(s.bytes).equals("private-key")) go(() -> showImportPrivate(new String(s.bytes, StandardCharsets.UTF_8)));
        else status(T.t("This is not a Vault Semplice private key.", "Questa non è una chiave privata di Vault Semplice."), true);
    }

    /** What came out of a vault. */
    private static final class Opened {
        Source file;
        String text;
        VaultQr.Content qr;
        Bitmap picture;
    }

    /** null password = the ones remembered for the keys. */
    private void unlock(String pass) {
        byte[] in = input;
        String kind = inputKind;
        Source rec = recap;
        Context c = getContext();
        boolean pq = kind.equals("post-quantum"), core = kind.equals("core-lock");
        if (pass != null && pass.isEmpty() && !(core && !recapWithPassword())) {
            status(T.t("Write the password.", "Scrivi la password."), true);
            return;
        }
        boolean keep = rememberKey && pq && pass != null;
        List<People.OwnKey> keys = new ArrayList<>(People.get(c).keys);
        work(T.t("Opening", "Apertura in corso"), () -> {
            Opened o = new Opened();
            if (kind.equals("qr")) {
                o.qr = VaultQr.classify(VaultQr.open(new String(in, StandardCharsets.UTF_8), pass));
                o.text = o.qr.text;
                return o;
            }
            VaultCrypto.DecryptedVault v = null;
            if (pq) {
                VaultException wrong = null, other = new VaultException("unlock", "");
                for (People.OwnKey k : keys) {
                    String p = pass != null ? pass : Secrets.open(k.secret);
                    if (p == null) continue;
                    try {
                        v = PqCrypto.open(Sealed.vaultBytes(in), k.priv, p);
                        if (keep) k.secret = Secrets.seal(p);
                        break;
                    } catch (VaultException e) {
                        // with more keys the useful reason is "wrong password", not "another key"
                        if (e.code.equals("keyMismatch")) other = e;
                        else wrong = e;
                    }
                }
                if (v == null) throw wrong != null ? wrong : other;
                if (keep) People.get(c).save();
            } else if (core) {
                v = CoreLock.decrypt(in, new String(rec.bytes, StandardCharsets.UTF_8), pass, null);
            } else {
                v = VaultCrypto.decrypt(in, pass, Store.openCount(c, in), Store.openCounts(c));
                Store.countOpen(c, in, v);
            }
            o.file = new Source(v.fileName, v.mimeType, v.bytes);
            if (o.file.isText()) o.text = new String(v.bytes, StandardCharsets.UTF_8);
            else if (o.file.isImage()) {
                try {
                    o.picture = thumbnail(ImageDecoder.createSource(ByteBuffer.wrap(v.bytes)), 1080);
                } catch (Exception | OutOfMemoryError ignored) {
                    // offered as a file
                }
            }
            return o;
        }, o -> {
            if (!pq && !core) {
                if (to == null) password = pass;
                if (to == null) Store.remember(c, pass);
            }
            input = null;
            inputFile = null;
            recap = null;
            openPassword = "";
            replace(() -> showOpened(o));
        }, this::showUnlock);
    }

    private void showOpened(Opened o) {
        begin(o.qr != null ? "Vault QR" : o.text != null ? T.t("Decrypted message", "Messaggio decifrato") : o.file.name, false);
        if (o.qr != null && o.qr.kind.equals("wifi")) {
            LinearLayout c = ui.card();
            c.addView(ui.label("Wi-Fi", 13, ui.muted, true));
            c.addView(ui.label(o.qr.ssid, 18, ui.text, true));
            c.addView(ui.label(o.qr.password, 16, ui.text, false));
            add(c);
            footer.addView(ui.button(R.drawable.vk_copy, T.t("Copy the password", "Copia la password"), true, () -> copySecret(o.qr.password)));
            return;
        }
        if (o.qr != null && o.qr.kind.equals("link")) {
            LinearLayout c = ui.card();
            c.addView(ui.label(o.qr.host, 18, ui.text, true));
            c.addView(ui.label(o.qr.url, 14, ui.muted, false));
            add(c);
            if (!o.qr.secure) note(T.t("The address is not protected (http).", "L'indirizzo non è protetto (http)."));
            footer.addView(ui.buttons(ui.button(R.drawable.vk_copy, T.t("Copy", "Copia"), false, () -> copySecret(o.qr.url)),
                ui.button(R.drawable.vk_link, T.t("Open the site", "Apri il sito"), true, () -> {
                    try {
                        getContext().startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(o.qr.url)).addCategory(Intent.CATEGORY_BROWSABLE).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                    } catch (RuntimeException e) {
                        status(T.t("No browser found.", "Nessun browser trovato."), true);
                    }
                })));
            return;
        }
        if (o.text != null) {
            LinearLayout c = ui.card();
            TextView t = ui.label(o.text, 17, ui.text, false);
            t.setLineSpacing(0, 1.12f);
            if (!host.inKeyboard()) t.setTextIsSelectable(true);
            c.addView(t);
            add(c);
            List<View> b = new ArrayList<>();
            b.add(ui.button(R.drawable.vk_copy, T.t("Copy", "Copia"), false, () -> copySecret(o.text)));
            if (o.file != null && !o.file.name.equals(MESSAGE_NAME)) b.add(ui.button(R.drawable.vk_save, T.t("Save", "Salva"), false, () -> saveFile(o.file)));
            b.add(ui.button(R.drawable.vk_lock, T.t("Reply encrypted", "Rispondi cifrato"), true, () -> {
                draft = "";
                draftFromField = false;
                go(this::showText);
            }));
            footer.addView(ui.buttons(b.toArray(new View[0])));
            return;
        }
        if (o.picture != null) {
            ImageView p = new ImageView(getContext());
            p.setImageBitmap(o.picture);
            p.setAdjustViewBounds(true);
            p.setContentDescription(o.file.name);
            p.setBackground(ui.round(ui.card, 16, 0));
            p.setClipToOutline(true);
            add(p);
        } else fileCard(o.file.name, size(o.file) + " · " + o.file.mime, null);
        List<View> b = new ArrayList<>();
        if (o.file.isImage() && host.canInsert() && host.acceptsImage(o.file.mime)) b.add(ui.button(R.drawable.vk_send, T.t("Insert", "Inserisci"), false, () -> insertImage(o.file)));
        b.add(ui.button(R.drawable.vk_share, T.t("Share", "Condividi"), false, () -> shareFile(o.file, null)));
        b.add(ui.button(R.drawable.vk_save, T.t("Save", "Salva"), true, () -> saveFile(o.file)));
        footer.addView(ui.buttons(b.toArray(new View[0])));
    }

    private void insertImage(Source s) {
        boolean ok = false;
        try {
            ok = host.insertImage(OutProvider.put(getContext(), s.name, s.bytes), s.mime, s.name);
        } catch (java.io.IOException ignored) {
            // told below
        }
        status(ok ? T.t("Image inserted", "Immagine inserita") : T.t("This app does not accept images from the keyboard: use Share.", "Questa app non accetta immagini dalla tastiera: usa Condividi."), !ok);
    }

    private void insertText(String text, String done) {
        boolean ok = host.insert(text, false);
        status(ok ? done : T.t("The app did not accept it.", "L'app non l'ha accettato."), !ok);
    }

    private void copySecret(String text) {
        Store.copy(getContext(), text, true);
        status(Store.flag(getContext(), "autoclear", true) ? T.t("Copied: the clipboard is emptied in one minute", "Copiato: gli appunti si svuotano fra un minuto") : T.t("Copied", "Copiato"), false);
    }

    // ---------------------------------------------------------------------- Vault QR

    private int qrKind;
    private String qrText = "", qrWifi = "", qrWifiPassword = "";

    private void showQr() {
        begin(T.t("Create a Vault QR", "Crea un Vault QR"), true);
        add(ui.chips(ui.chip(T.t("Text or link", "Testo o link"), qrKind == 0, () -> { qrKind = 0; showQr(); }), ui.chip("Wi-Fi", qrKind == 1, () -> { qrKind = 1; showQr(); }),
            ui.chip(T.t("Read a QR", "Leggi un QR"), false, () -> go(this::showScan))));
        if (qrKind == 0) {
            EditText t = field(T.t("Text or link to protect", "Testo o link da proteggere"), MESSAGE, qrText);
            watch(t, s -> qrText = s);
            add(t);
        } else {
            EditText n = field(T.t("Network name", "Nome della rete"), PLAIN, qrWifi);
            watch(n, s -> qrWifi = s);
            add(n);
            passwordField(T.t("Wi-Fi password", "Password del Wi-Fi"), qrWifiPassword, false, 0, s -> qrWifiPassword = s);
        }
        if (password.isEmpty()) password = Store.remembered();
        passwordField(T.t("Password that opens the QR", "Password che apre il QR"), password, true, VaultQr.MIN_PASSWORD, p -> password = p);
        onEnter = this::makeQr;
        footer.addView(ui.button(R.drawable.vk_qr, T.t("Create the QR code", "Crea il QR code"), true, onEnter));
        activate(fields.get(0));
    }

    private void makeQr() {
        String content = qrKind == 0 ? qrText : VaultQr.wifiText(qrWifi, qrWifiPassword, qrWifiPassword.isEmpty() ? "nopass" : "WPA");
        if ((qrKind == 0 ? qrText : qrWifi).trim().isEmpty()) {
            status(T.t("Write what the QR must contain.", "Scrivi cosa deve contenere il QR."), true);
            return;
        }
        String pass = password;
        work(T.t("Creating the QR code", "Creazione del QR code"), () -> VaultQr.link(VaultQr.seal(content, pass)), link -> {
            Store.remember(getContext(), pass);
            qrText = "";
            qrWifi = "";
            qrWifiPassword = "";
            replace(() -> showQrResult(link));
        }, this::showQr);
    }

    static Bitmap qrBitmap(String link, int side) {
        boolean[][] m = VaultQr.matrix(link);
        int n = m.length + 8, cell = Math.max(2, side / n), size = n * cell;
        int[] px = new int[size * size];
        java.util.Arrays.fill(px, Color.WHITE);
        for (int y = 0; y < m.length; y++) for (int x = 0; x < m.length; x++) if (m[y][x]) {
            for (int dy = 0; dy < cell; dy++) {
                int row = ((y + 4) * cell + dy) * size + (x + 4) * cell;
                java.util.Arrays.fill(px, row, row + cell, 0xFF0B1220);
            }
        }
        return Bitmap.createBitmap(px, size, size, Bitmap.Config.ARGB_8888);
    }

    private void showQrResult(String link) {
        begin(T.t("Vault QR ready", "Vault QR pronto"), false);
        Bitmap b = qrBitmap(link, 900);
        java.io.ByteArrayOutputStream png = new java.io.ByteArrayOutputStream();
        b.compress(Bitmap.CompressFormat.PNG, 100, png);
        Source s = new Source("vault-qr.png", "image/png", png.toByteArray());
        ImageView v = new ImageView(getContext());
        v.setImageBitmap(b);
        v.setContentDescription(T.t("QR code protected by a password", "QR code protetto da password"));
        v.setBackground(ui.round(Color.WHITE, 16, 0));
        v.setClipToOutline(true);
        LayoutParams p = ui.lp(ui.dp(190), ui.dp(190), 0, 0, 0, 0, 0);
        p.gravity = Gravity.CENTER_HORIZONTAL;
        body.addView(v, p);
        note(T.t("The camera of any phone reads it, Vault Semplice opens it; the content appears only with the password.", "Lo legge la fotocamera di qualsiasi telefono e lo apre Vault Semplice; il contenuto compare solo con la password."));
        View share = ui.button(R.drawable.vk_share, T.t("Share", "Condividi"), !(host.canInsert() && host.acceptsImage("image/png")), () -> shareFile(s, null));
        footer.addView(host.canInsert() && host.acceptsImage("image/png") ? ui.buttons(ui.button(R.drawable.vk_send, T.t("Send the QR", "Invia il QR"), true, () -> insertImage(s)), share) : ui.buttons(share));
        View linkButton = host.canInsert() ? ui.button(R.drawable.vk_link, T.t("Insert link", "Inserisci link"), false, () -> insertText(link, T.t("Link inserted", "Link inserito")))
            : ui.button(R.drawable.vk_link, T.t("Copy link", "Copia link"), false, () -> { Store.copy(getContext(), link, false); status(T.t("Link copied", "Link copiato"), false); });
        footer.addView(ui.buttons(linkButton, ui.button(R.drawable.vk_save, T.t("Save", "Salva"), false, () -> saveFile(s))), ui.wide(8));
    }

    private void showScan() {
        begin(T.t("Read a QR", "Leggi un QR"), false);
        Uri u = clipUri();
        if (u != null) add(ui.button(R.drawable.vk_paste, T.t("Image in the clipboard", "Immagine negli appunti"), true, () -> work(T.t("Reading", "Lettura"), () -> Source.read(getContext(), u), this::scan, this::showScan)));
        add(ui.button(R.drawable.vk_camera, T.t("Take a picture of the QR", "Fotografa il QR"), u == null, () -> pick(PickActivity.CAMERA, this::scan)));
        add(ui.button(R.drawable.vk_image, T.t("Choose an image", "Scegli un'immagine"), false, () -> pick(PickActivity.IMAGE, this::scan)));
        note(T.t("Vault QR codes ask for their password, the others show what they contain without opening it.", "I Vault QR chiedono la password; gli altri mostrano cosa contengono, senza aprirlo."));
    }

    private void scan(Source s) {
        work(T.t("Reading the QR", "Lettura del QR"), () -> {
            String t;
            try {
                t = QrReader.read(thumbnail(ImageDecoder.createSource(ByteBuffer.wrap(s.bytes)), 1600));
            } catch (java.io.IOException e) {
                t = null;
            }
            if (t == null) throw new VaultException("read", T.t("No QR code found in this image.", "Nessun QR code trovato in questa immagine."));
            return t;
        }, t -> {
            String v = Vaults.find(t);
            if (v != null && Vaults.kind(v.getBytes(StandardCharsets.UTF_8)).equals("qr")) {
                input = v.getBytes(StandardCharsets.UTF_8);
                inputFile = null;
                inputKind = "qr";
                openPassword = "";
                replace(this::showUnlock);
                return;
            }
            Opened o = new Opened();
            o.qr = VaultQr.classify(t);
            o.text = t;
            replace(() -> showOpened(o));
        }, this::showScan);
    }

    // --------------------------------------------------------------- contacts and keys

    private void showPeople() {
        begin(T.t("Contacts and keys", "Contatti e chiavi"), false);
        People p = People.get(getContext());
        title(T.t("Your key", "La tua chiave"));
        if (p.keys.isEmpty()) {
            note(T.t("With a key of your own people can write to you without agreeing on a password. It is post-quantum: ML-KEM-1024 and X25519.", "Con una chiave tua gli altri ti scrivono senza accordarsi su una password. È post-quantum: ML-KEM-1024 e X25519."));
            add(ui.buttons(ui.button(R.drawable.vk_key, T.t("Create", "Crea"), true, () -> go(this::showCreateKey)), ui.button(R.drawable.vk_file, T.t("Import", "Importa"), false, () -> pick(PickActivity.FILE, this::importPicked))));
        }
        for (People.OwnKey k : p.keys) {
            add(entry(R.drawable.vk_key, Vaults.fingerprint(k.keyId), k.secret.isEmpty() ? T.t("Asks for its password", "Chiede la sua password") : T.t("Password remembered on this phone", "Password ricordata su questo telefono"), () -> go(() -> showOwnKey(k))));
        }
        title(T.t("Contacts", "Contatti"));
        for (People.Contact c : p.contacts) add(entry(c.hasKey() ? R.drawable.vk_shield : R.drawable.vk_lock, c.name, c.hasKey() ? T.t("Public key ", "Chiave pubblica ") + Vaults.fingerprint(c.keyId) : T.t("Shared password", "Password condivisa"), () -> go(() -> showContact(c))));
        add(ui.buttons(ui.button(R.drawable.vk_lock, T.t("With a password", "Con password"), p.contacts.isEmpty() && !p.keys.isEmpty(), () -> go(this::showAddPassword)),
            ui.button(R.drawable.vk_shield, T.t("With their key", "Con la sua chiave"), false, () -> go(this::showAddKeyHow))));
    }

    private View entry(int icon, String one, String two, Runnable click) {
        LinearLayout r = ui.row();
        r.setBackground(ui.press(ui.card, 16, ui.stroke));
        r.setPadding(ui.dp(12), ui.dp(9), ui.dp(12), ui.dp(9));
        r.addView(ui.icon(icon, ui.accent, 22), ui.lp(ui.dp(22), ui.dp(22), 0, 0, 0, 12, 0));
        LinearLayout w = ui.column();
        w.addView(ui.label(one, 15, ui.text, true));
        w.addView(ui.label(two, 13, ui.muted, false));
        r.addView(w, ui.lp(0, LayoutParams.WRAP_CONTENT, 1, 0, 0, 0, 0));
        tap(r, one + ", " + two, click);
        return r;
    }

    private View codeCard(String label, String keyId) {
        LinearLayout c = ui.card();
        c.addView(ui.label(label, 13, ui.muted, false));
        c.addView(ui.label(Vaults.fingerprint(keyId), 17, ui.text, true));
        return c;
    }

    private boolean savePeople() {
        try {
            People.get(getContext()).save();
            return true;
        } catch (Exception e) {
            status(T.t("Not saved: the phone has no space left.", "Non salvato: il telefono non ha più spazio."), true);
            return false;
        }
    }

    private String newPassword = "", newName = "";
    private boolean newRemember = true;

    private void showCreateKey() {
        begin(T.t("Create your key", "Crea la tua chiave"), true);
        activate(passwordField(T.t("Password that protects the key", "Password che protegge la chiave"), newPassword, true, 10, s -> newPassword = s));
        add(ui.toggle(T.t("Remember it on this phone", "Ricordala su questo telefono"), newRemember, v -> newRemember = v));
        onEnter = this::createKey;
        footer.addView(ui.button(R.drawable.vk_key, T.t("Create the key", "Crea la chiave"), true, onEnter));
    }

    private void createKey() {
        String p = newPassword;
        if (p.length() < 10) {
            status(T.t("Use at least 10 characters.", "Usa almeno 10 caratteri."), true);
            return;
        }
        boolean keep = newRemember;
        work(T.t("Creating the key", "Creazione della chiave"), () -> {
            PqCrypto.KeyFiles f = PqCrypto.createKeyFiles(p);
            People.OwnKey k = new People.OwnKey();
            k.keyId = f.keyId;
            k.pub = f.publicText;
            k.priv = f.privateText;
            if (keep) k.secret = Secrets.seal(p);
            return k;
        }, k -> {
            newPassword = "";
            People.get(getContext()).keys.add(k);
            replace(() -> showOwnKey(k));
            if (savePeople()) status(T.t("Key created. Save a copy: if you lose it, nobody can open what is written to you.", "Chiave creata. Salvane una copia: se la perdi, nessuno può aprire quello che ti scrivono."), false);
        }, this::showCreateKey);
    }

    private void showOwnKey(People.OwnKey k) {
        begin(T.t("Your key", "La tua chiave"), false);
        add(codeCard(T.t("Security code", "Codice di sicurezza"), k.keyId));
        note(T.t("Send the public key to whoever wants to write to you, then read them this code by voice: if it matches, nobody changed the key on the way.", "Manda la chiave pubblica a chi vuole scriverti, poi leggigli questo codice a voce: se coincide, nessuno ha cambiato la chiave per strada."));
        if (!k.pub.isEmpty()) {
            Source pub = new Source(T.t("my-key", "la-mia-chiave") + ".vspub", null, k.pub.getBytes(StandardCharsets.UTF_8));
            View first = host.canInsert() ? ui.button(R.drawable.vk_send, T.t("Insert the public key", "Inserisci la chiave pubblica"), true, () -> insertText(k.pub, T.t("Public key inserted", "Chiave pubblica inserita")))
                : ui.button(R.drawable.vk_copy, T.t("Copy the public key", "Copia la chiave pubblica"), true, () -> { Store.copy(getContext(), k.pub, false); status(T.t("Public key copied", "Chiave pubblica copiata"), false); });
            add(ui.buttons(first, ui.button(R.drawable.vk_share, T.t("As a file", "Come file"), false, () -> shareFile(pub, null))));
        }
        add(ui.button(R.drawable.vk_save, T.t("Save a copy of the private key", "Salva una copia della chiave privata"), false, () -> saveFile(new Source("vault-semplice-" + Vaults.fingerprint(k.keyId).substring(0, 4) + ".vspriv", null, k.priv.getBytes(StandardCharsets.UTF_8)))));
        if (!k.secret.isEmpty()) add(ui.button(R.drawable.vk_eye, T.t("Forget the password on this phone", "Dimentica la password su questo telefono"), false, () -> {
            k.secret = "";
            boolean ok = savePeople();
            showOwnKey(k);
            if (ok) status(T.t("Password forgotten", "Password dimenticata"), false);
        }));
        add(ui.button(R.drawable.vk_trash, T.t("Delete this key", "Elimina questa chiave"), false, () -> go(() -> confirm(T.t("Delete the key?", "Eliminare la chiave?"), T.t("Without a saved copy, the vaults encrypted for this key will never open again.", "Senza una copia salvata, i vault cifrati per questa chiave non si apriranno mai più."), () -> {
            People.get(getContext()).keys.remove(k);
            savePeople();
            startPeople();
        }))));
    }

    private void confirm(String title, String text, Runnable yes) {
        begin(title, false);
        note(text);
        footer.addView(ui.buttons(ui.button(0, T.t("Cancel", "Annulla"), true, this::back), ui.button(R.drawable.vk_trash, T.t("Delete", "Elimina"), false, yes)));
    }

    private void showContact(People.Contact c) {
        begin(c.name, false);
        if (c.hasKey()) {
            add(codeCard(T.t("Security code", "Codice di sicurezza"), c.keyId));
            note(T.t("Ask " + c.name + " to read you theirs: they must be the same.", "Fatti leggere da " + c.name + " il suo: devono essere uguali."));
        } else note(T.t("The shared password is stored encrypted on this phone.", "La password condivisa è conservata cifrata su questo telefono."));
        add(ui.button(R.drawable.vk_lock, T.t("Write an encrypted message", "Scrivi un messaggio cifrato"), true, () -> { to = c; go(this::showText); }));
        add(ui.button(R.drawable.vk_trash, T.t("Delete the contact", "Elimina il contatto"), false, () -> go(() -> confirm(T.t("Delete " + c.name + "?", "Eliminare " + c.name + "?"), T.t("The messages already sent stay as they are.", "I messaggi già inviati restano come sono."), () -> {
            People.get(getContext()).contacts.remove(c);
            if (to == c) to = null;
            savePeople();
            startPeople();
        }))));
    }

    private void showAddPassword() {
        begin(T.t("Contact with a shared password", "Contatto con password condivisa"), true);
        EditText n = field(T.t("Name", "Nome"), NAME, newName);
        watch(n, s -> newName = s);
        add(n);
        passwordField(T.t("Password you both know", "Password che conoscete entrambi"), newPassword, true, 10, s -> newPassword = s);
        note(T.t("Agree on it in person or by phone, not in the same chat.", "Accordatevi di persona o al telefono, non nella stessa chat."));
        onEnter = () -> {
            String name = newName.trim();
            if (name.isEmpty() || newPassword.length() < 10) {
                status(name.isEmpty() ? T.t("Write the name.", "Scrivi il nome.") : T.t("Use at least 10 characters.", "Usa almeno 10 caratteri."), true);
                return;
            }
            People.Contact c = new People.Contact();
            c.name = name;
            try {
                c.secret = Secrets.seal(newPassword);
            } catch (Exception e) {
                status(T.t("This phone cannot store the password safely.", "Questo telefono non può conservare la password in modo sicuro."), true);
                return;
            }
            addContact(c);
        };
        footer.addView(ui.button(R.drawable.vk_check, T.t("Save", "Salva"), true, onEnter));
        activate(n);
    }

    private void addContact(People.Contact c) {
        People.get(getContext()).contacts.add(c);
        if (!savePeople()) {
            People.get(getContext()).contacts.remove(c);
            return;
        }
        newName = "";
        newPassword = "";
        to = c;
        replace(() -> showContact(c));
        status(T.t("Contact saved", "Contatto salvato"), false);
    }

    private void showAddKeyHow() {
        begin(T.t("Add their key", "Aggiungi la sua chiave"), false);
        note(T.t("Ask them for their public key: it is the .vspub file, or the text they get from “Your key”.", "Chiedi la chiave pubblica: è il file .vspub, oppure il testo che si ottiene da “La tua chiave”."));
        CharSequence t = clipText();
        String v = t == null ? null : Vaults.find(t);
        boolean inClip = v != null && Vaults.kind(v.getBytes(StandardCharsets.UTF_8)).equals("public-key");
        if (inClip) add(ui.button(R.drawable.vk_paste, T.t("Use the key in the clipboard", "Usa la chiave negli appunti"), true, () -> replace(() -> showAddKey(v))));
        add(ui.button(R.drawable.vk_file, T.t("Choose the .vspub file", "Scegli il file .vspub"), !inClip, () -> pick(PickActivity.FILE, s -> {
            if (Vaults.kind(s.bytes).equals("public-key")) replace(() -> showAddKey(new String(s.bytes, StandardCharsets.UTF_8)));
            else status(T.t("This is not a Vault Semplice public key.", "Questa non è una chiave pubblica di Vault Semplice."), true);
        })));
    }

    private void showAddKey(String text) {
        PqCrypto.PublicKey k;
        try {
            k = PqCrypto.importPublicKey(text);
        } catch (VaultException e) {
            message(T.t("Key not valid", "Chiave non valida"), T.error(e));
            return;
        }
        People.Contact known = People.get(getContext()).byKey(k.keyId);
        if (known != null) {
            showContact(known);
            return;
        }
        begin(T.t("Add their key", "Aggiungi la sua chiave"), true);
        add(codeCard(T.t("Security code to compare by voice", "Codice di sicurezza da confrontare a voce"), k.keyId));
        EditText n = field(T.t("Whose key is it?", "Di chi è questa chiave?"), NAME, newName);
        watch(n, s -> newName = s);
        add(n);
        onEnter = () -> {
            if (newName.trim().isEmpty()) {
                status(T.t("Write the name.", "Scrivi il nome."), true);
                return;
            }
            People.Contact x = new People.Contact();
            x.name = newName.trim();
            x.pub = text;
            x.keyId = k.keyId;
            addContact(x);
        };
        footer.addView(ui.button(R.drawable.vk_check, T.t("Save", "Salva"), true, onEnter));
        activate(n);
    }

    private void showImportPrivate(String text) {
        PqCrypto.KeyInfo info;
        try {
            info = PqCrypto.inspectPrivateKey(text);
        } catch (VaultException e) {
            message(T.t("Key not valid", "Chiave non valida"), T.error(e));
            return;
        }
        begin(T.t("Import your private key", "Importa la tua chiave privata"), true);
        add(codeCard(T.t("Security code", "Codice di sicurezza"), info.keyId));
        activate(passwordField(T.t("Password of the key", "Password della chiave"), newPassword, false, 0, s -> newPassword = s));
        add(ui.toggle(T.t("Remember it on this phone", "Ricordala su questo telefono"), newRemember, v -> newRemember = v));
        onEnter = () -> {
            String p = newPassword;
            boolean keep = newRemember;
            work(T.t("Checking the key", "Controllo della chiave"), () -> {
                PqCrypto.KeyPair pair = PqCrypto.unlockPrivateKey(text, p);
                try {
                    People.OwnKey k = new People.OwnKey();
                    k.keyId = pair.keyId;
                    k.pub = PqCrypto.exportPublicKey(pair.publicPart());
                    k.priv = text;
                    if (keep) k.secret = Secrets.seal(p);
                    return k;
                } finally {
                    pair.wipe();
                }
            }, k -> {
                newPassword = "";
                People all = People.get(getContext());
                all.keys.remove(all.own(k.keyId));
                all.keys.add(k);
                boolean open = input != null && inputKind.equals("post-quantum");
                if (open) openPassword = p;
                replace(open ? this::showUnlock : () -> showOwnKey(k));
                if (savePeople() && !open) status(T.t("Key imported", "Chiave importata"), false);
            }, () -> showImportPrivate(text));
        };
        footer.addView(ui.button(R.drawable.vk_check, T.t("Import", "Importa"), true, onEnter));
    }

    // --------------------------------------------------------------- password generator

    private int genLength = 20;
    private boolean genSymbols = true;

    private void showGenerator() {
        begin(T.t("New password", "Nuova password"), false);
        String p = Vaults.password(genLength, genSymbols);
        LinearLayout c = ui.row();
        c.setBackground(ui.round(ui.card, 18, ui.stroke));
        c.setPadding(ui.dp(14), ui.dp(8), ui.dp(6), ui.dp(8));
        TextView t = ui.label(p, 18, ui.text, false);
        t.setTypeface(Typeface.MONOSPACE);
        c.addView(t, ui.lp(0, LayoutParams.WRAP_CONTENT, 1, 0, 0, 0, 0));
        c.addView(ui.iconButton(R.drawable.vk_refresh, T.t("Another one", "Un'altra"), v -> showGenerator()));
        add(c);
        int[] ls = {12, 16, 20, 28, 40};
        View[] chips = new View[ls.length];
        for (int i = 0; i < ls.length; i++) { int k = ls[i]; chips[i] = ui.chip(String.valueOf(k), genLength == k, () -> { genLength = k; showGenerator(); }); }
        title(T.t("Length", "Lunghezza"));
        add(ui.chips(chips));
        add(ui.toggle(T.t("With symbols", "Con simboli"), genSymbols, v -> { genSymbols = v; showGenerator(); }));
        View copy = ui.button(R.drawable.vk_copy, T.t("Copy", "Copia"), !host.canInsert(), () -> copySecret(p));
        footer.addView(host.canInsert() ? ui.buttons(ui.button(R.drawable.vk_check, T.t("Insert", "Inserisci"), true, () -> insertText(p, T.t("Password inserted. Save it in your password manager.", "Password inserita. Salvala nel tuo gestore di password."))), copy)
            : ui.buttons(copy, ui.button(R.drawable.vk_lock, T.t("Use it to encrypt", "Usala per cifrare"), false, () -> { password = p; to = null; go(this::showText); })));
    }

    // ------------------------------------------------------------------------ options

    private void showSettings() {
        begin(T.t("Settings", "Impostazioni"), false);
        Context c = getContext();
        add(ui.toggle(T.t("Keep the last password for 10 minutes, or until the screen turns off", "Tieni l'ultima password per 10 minuti, o finché lo schermo non si spegne"), Store.flag(c, "session", true), v -> { Store.setFlag(c, "session", v); if (!v) Store.forget(); }));
        add(ui.toggle(T.t("Empty the clipboard one minute after copying something decrypted", "Svuota gli appunti un minuto dopo aver copiato qualcosa di decifrato"), Store.flag(c, "autoclear", true), v -> Store.setFlag(c, "autoclear", v)));
        add(ui.button(R.drawable.vk_settings, T.t("Keyboard settings", "Impostazioni della tastiera"), false, host::openSettings));
        note(T.t("Vault Keyboard has no internet permission: it cannot send what you type anywhere.", "Vault Keyboard non ha il permesso di usare internet: non può mandare da nessuna parte quello che scrivi."));
    }
}
