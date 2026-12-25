/*
 * Copyright (c) 2013 Menny Even-Danan
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.menny.android.anysoftkeyboard;

import android.content.BroadcastReceiver;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.res.Configuration;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.os.UserManager;
import android.text.InputType;
import android.text.TextUtils;
import android.util.DisplayMetrics;
import android.view.KeyEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.ExtractedText;
import android.view.inputmethod.ExtractedTextRequest;
import android.view.inputmethod.InputConnection;
import androidx.annotation.NonNull;
import androidx.core.graphics.ColorUtils;
import androidx.core.view.WindowCompat;
import androidx.core.view.inputmethod.EditorInfoCompat;
import androidx.core.view.inputmethod.InputConnectionCompat;
import androidx.core.view.inputmethod.InputContentInfoCompat;
import com.anysoftkeyboard.api.KeyCodes;
import com.anysoftkeyboard.keyboards.Keyboard;
import com.anysoftkeyboard.keyboards.views.AnyKeyboardView;
import com.anysoftkeyboard.keyboards.views.KeyboardViewContainerView;
import com.anysoftkeyboard.saywhat.PublicNotices;
import com.vaultsemplice.keyboard.LockButton;
import com.vaultsemplice.keyboard.VaultPanel;

/*
 * Why is this class exists?
 * Well, I first released ASK as SoftKeyboard main class, and then renamed the class, but I can't do that
 * and still support upgrade... so SoftKeyboard inherits from the actual class
 */
public class SoftKeyboard extends PublicNotices {

  /* DEVELOPERS NOTICE:
  This TURNED-OFF code is used to simulate
  a very slow InputConnection updates:
  On some devices and apps, the onUpdateSelection callback will be
  very delayed, and may get com.anysoftkeyboard.ime.AnySoftKeyboardSuggestions.mGlobalCursorPosition
  out-of-sync.
   */
  private static final boolean DELAY_SELECTION_UPDATES = false;
  private Handler mDelayer = null;

  // ---------------------------------------------------------------- Vault layer
  // (changes to AnySoftKeyboard for Vault Keyboard, 2026: the panel itself is in :ime:vault)

  private VaultPanel mVault;
  private LockButton mLock;
  private String mVaultApp;
  private long mVaultHiddenAt;
  private boolean mVaultPicking;
  private boolean mVaultHiding;
  private final BroadcastReceiver mScreenOff =
      new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
          closeVault();
          VaultPanel.forgetSession();
          VaultPanel.cleanFiles(SoftKeyboard.this);
        }
      };
  private final ClipboardManager.OnPrimaryClipChangedListener mVaultClip = this::updateLock;

  private final VaultPanel.Host mVaultHost =
      new VaultPanel.Host() {
        @Override
        public boolean inKeyboard() {
          return true;
        }

        @Override
        public boolean canInsert() {
          return getCurrentInputConnection() != null && editorType() != InputType.TYPE_NULL;
        }

        @Override
        public boolean insert(CharSequence text, boolean replaceField) {
          final InputConnection ic = getCurrentInputConnection();
          if (ic == null) return false;
          ic.beginBatchEdit();
          ic.finishComposingText();
          if (replaceField) {
            final CharSequence selected = ic.getSelectedText(0);
            if (TextUtils.isEmpty(selected)) ic.performContextMenuAction(android.R.id.selectAll);
          }
          final boolean ok = ic.commitText(text, 1);
          ic.endBatchEdit();
          return ok;
        }

        @Override
        public boolean canSend() {
          final EditorInfo ei = getCurrentInputEditorInfo();
          return ei != null
              && (ei.imeOptions & EditorInfo.IME_MASK_ACTION) == EditorInfo.IME_ACTION_SEND;
        }

        @Override
        public void send() {
          final InputConnection ic = getCurrentInputConnection();
          if (ic != null) ic.performEditorAction(EditorInfo.IME_ACTION_SEND);
        }

        @Override
        public CharSequence fieldText() {
          final InputConnection ic = getCurrentInputConnection();
          // what is in a password field stays there
          if (ic == null || isTextPassword(getCurrentInputEditorInfo())) return null;
          final CharSequence selected = ic.getSelectedText(0);
          if (!TextUtils.isEmpty(selected)) return selected;
          final ExtractedText all = ic.getExtractedText(new ExtractedTextRequest(), 0);
          return all == null || TextUtils.isEmpty(all.text) ? null : all.text.toString();
        }

        @Override
        public boolean acceptsImage(String mime) {
          final EditorInfo ei = getCurrentInputEditorInfo();
          if (ei == null) return false;
          for (String accepted : EditorInfoCompat.getContentMimeTypes(ei)) {
            if (ClipDescription.compareMimeTypes(mime, accepted)) return true;
          }
          return false;
        }

        @Override
        public boolean insertImage(Uri uri, String mime, String label) {
          final InputConnection ic = getCurrentInputConnection();
          final EditorInfo ei = getCurrentInputEditorInfo();
          if (ic == null || ei == null) return false;
          final InputContentInfoCompat content =
              new InputContentInfoCompat(
                  uri, new ClipDescription(label, new String[] {mime}), null);
          return InputConnectionCompat.commitContent(
              ic, ei, content, InputConnectionCompat.INPUT_CONTENT_GRANT_READ_URI_PERMISSION, null);
        }

        @Override
        public String app() {
          final EditorInfo ei = getCurrentInputEditorInfo();
          return ei == null ? null : ei.packageName;
        }

        @Override
        public void onPage(boolean typing) {
          arrangeVault();
        }

        @Override
        public void openSettings() {
          closeVault();
          launchSettings();
        }

        @Override
        public void close() {
          closeVault();
        }
      };

  private int editorType() {
    final EditorInfo ei = getCurrentInputEditorInfo();
    return ei == null ? InputType.TYPE_NULL : ei.inputType;
  }

  private boolean unlocked() {
    final UserManager users = getSystemService(UserManager.class);
    return users == null || users.isUserUnlocked();
  }

  private boolean darkKeyboard() {
    if (getInputView() instanceof AnyKeyboardView view) {
      // light letters mean a dark keyboard, whatever the theme is called
      return ColorUtils.calculateLuminance(
              view.getCurrentResourcesHolder().getKeyTextColor().getDefaultColor() | 0xFF000000)
          > 0.4;
    }
    return (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
        == Configuration.UI_MODE_NIGHT_YES;
  }

  private void openVault() {
    if (mVault != null || getInputViewContainer() == null) return;
    if (!unlocked()) {
      showToastMessage(R.string.vault_unlock_phone, true);
      return;
    }
    abortCorrectionAndResetPredictionState(false);
    mVaultApp = mVaultHost.app();
    final boolean something = VaultPanel.clipboardHasVault(this);
    mVault = new VaultPanel(this, mVaultHost, darkKeyboard());
    final android.view.Window w = getWindow().getWindow();
    if (w != null && !BuildConfig.DEBUG) w.addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    getInputViewContainer().setPanel(mVault);
    if (something) mVault.startClipboard();
    else mVault.start();
    updateBackCallbackState();
  }

  private void closeVault() {
    if (mVault == null) return;
    final VaultPanel panel = mVault;
    mVault = null;
    panel.destroy();
    if (isQuickTextShowing()) super.handleCloseRequest();
    // the keys first: the strip comes back only above visible keys
    if (getInputView() instanceof View keys) keys.setVisibility(View.VISIBLE);
    if (getInputViewContainer() != null) getInputViewContainer().setPanel(null);
    final android.view.Window w = getWindow().getWindow();
    if (w != null) w.clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
    updateLock();
    updateBackCallbackState();
  }

  /** The keys are there only when something is being written; heights follow the screen. */
  private void arrangeVault() {
    if (mVault == null || getInputViewContainer() == null) return;
    if (mVault.getParent() == null) getInputViewContainer().setPanel(mVault);
    final View keys = (View) getInputView();
    if (isQuickTextShowing() && !mVault.typing()) super.handleCloseRequest();
    if (!isQuickTextShowing()) keys.setVisibility(mVault.typing() ? View.VISIBLE : View.GONE);
    final DisplayMetrics m = getResources().getDisplayMetrics();
    final int height = m.heightPixels, dp = Math.round(m.density);
    final int keysHeight = keys.getHeight() > 0 ? keys.getHeight() : height * 2 / 5;
    // the message being answered stays visible above, as far as the screen allows
    final int typing =
        Math.max(150 * dp, Math.min(330 * dp, height - keysHeight - Math.round(height * 0.16f)));
    // without the keys the panel reaches the bottom: the system bar must not cover its buttons
    final int below = mVault.typing() ? 0 : getInputViewContainer().getBottomSpace();
    mVault.setPadding(0, 0, 0, below);
    mVault.setHeights(
        Math.min(typing, Math.max(130 * dp, height - keysHeight - 24 * dp)),
        Math.min(Math.max(keysHeight + 90 * dp, 360 * dp + below), height * 7 / 10));
    if (mVault.typing()) setShiftFor(mVault.wantsCapital());
  }

  private void updateLock() {
    if (mLock == null) return;
    mLock.setVault(unlocked() && VaultPanel.clipboardHasVault(this));
  }

  private void installLock() {
    final KeyboardViewContainerView container = getInputViewContainer();
    if (container == null) return;
    mLock =
        new LockButton(
            this,
            darkKeyboard(),
            getResources().getDimensionPixelSize(R.dimen.candidate_strip_height),
            this::openVault);
    container.setStartAction(mLock);
    // the strip, the lock and the space under the keys have the colour of the theme
    if (getInputView() instanceof View keys
        && keys.getBackground() != null
        && keys.getBackground().getConstantState() != null) {
      container.setBackground(keys.getBackground().getConstantState().newDrawable(getResources()));
    }
    final android.view.Window w = getWindow().getWindow();
    if (w != null) {
      WindowCompat.getInsetsController(w, w.getDecorView())
          .setAppearanceLightNavigationBars(!darkKeyboard());
    }
    updateLock();
  }

  private boolean vaultTyping() {
    return mVault != null && mVault.typing() && mVault.getParent() != null;
  }

  @Override
  public void onStartInputView(EditorInfo info, boolean restarting) {
    super.onStartInputView(info, restarting);
    installLock();
    if (mVault == null) return;
    final boolean sameApp = TextUtils.equals(mVaultApp, info.packageName);
    if (!sameApp && VaultPanel.picking()) {
      // writing in the file chooser (its search): the keys serve it, the panel waits
      mVaultPicking = true;
      if (getInputView() instanceof View keys) keys.setVisibility(View.VISIBLE);
      getInputViewContainer().setPanel(null);
      return;
    }
    final boolean fresh = SystemClock.elapsedRealtime() - mVaultHiddenAt < 5 * 60 * 1000;
    if (mVaultPicking || restarting || (sameApp && fresh)) {
      mVaultPicking = false;
      arrangeVault();
      updateBackCallbackState();
    } else {
      closeVault();
    }
  }

  @Override
  public void onStartInput(EditorInfo attribute, boolean restarting) {
    super.onStartInput(attribute, restarting);
    if (mVaultPicking
        && !VaultPanel.picking()
        && mVault != null
        && TextUtils.equals(mVaultApp, attribute.packageName)
        && attribute.inputType != InputType.TYPE_NULL) {
      // the file has been chosen: the panel comes back where it was
      requestShowSelf(0);
    }
  }

  @Override
  public void onFinishInputView(boolean finishingInput) {
    super.onFinishInputView(finishingInput);
    mVaultHiddenAt = SystemClock.elapsedRealtime();
    if (VaultPanel.picking()) mVaultPicking = true;
    // finishing makes the keys visible again: the panel decides
    if (mVault != null && mVault.getParent() != null) arrangeVault();
  }

  @Override
  public View onCreateInputView() {
    if (mVault != null && mVault.getParent() instanceof ViewGroup old) old.removeView(mVault);
    final View created = super.onCreateInputView();
    mLock = null;
    if (mVault != null) arrangeVault();
    return created;
  }

  @Override
  public boolean onEvaluateFullscreenMode() {
    return mVault == null && super.onEvaluateFullscreenMode();
  }

  @Override
  public void hideWindow() {
    mVaultHiding = true;
    super.hideWindow();
    mVaultHiding = false;
  }

  @Override
  protected boolean hasStuffToClose() {
    return super.hasStuffToClose() || (mVault != null && mVault.getParent() != null);
  }

  @Override
  protected boolean handleCloseRequest() {
    if (super.handleCloseRequest()) {
      arrangeVault();
      return true;
    }
    // hidden because the file chooser is on the screen: the panel is needed when it comes back
    if (mVault == null || mVault.getParent() == null) return false;
    if (mVaultHiding && (mVaultPicking || VaultPanel.picking() || VaultPanel.justPicked())) return false;
    if (!mVault.back()) closeVault();
    return true;
  }

  @Override
  public void onKey(
      int primaryCode, Keyboard.Key key, int multiTapIndex, int[] nearByKeyCodes, boolean fromUI) {
    if (vaultTyping() && vaultKey(primaryCode, multiTapIndex)) return;
    super.onKey(primaryCode, key, multiTapIndex, nearByKeyCodes, fromUI);
  }

  /** The keys write in the panel: neither the app in front nor the dictionaries see them. */
  private boolean vaultKey(int code, int multiTap) {
    switch (code) {
      case KeyCodes.DELETE:
        mVault.backspace(false);
        break;
      case KeyCodes.DELETE_WORD:
        mVault.backspace(true);
        break;
      case KeyCodes.ENTER:
        mVault.enter();
        break;
      case KeyCodes.TAB:
        mVault.enter();
        break;
      case KeyCodes.ARROW_LEFT:
        mVault.moveCursor(-1);
        break;
      case KeyCodes.ARROW_RIGHT:
        mVault.moveCursor(1);
        break;
      case KeyCodes.CLIPBOARD_PASTE:
        mVault.paste();
        break;
      // these act on the text of the app in front, not on the panel
      case KeyCodes.ARROW_UP:
      case KeyCodes.ARROW_DOWN:
      case KeyCodes.MOVE_HOME:
      case KeyCodes.MOVE_END:
      case KeyCodes.FORWARD_DELETE:
      case KeyCodes.CLEAR_INPUT:
      case KeyCodes.CLIPBOARD_COPY:
      case KeyCodes.CLIPBOARD_CUT:
      case KeyCodes.CLIPBOARD_SELECT:
      case KeyCodes.CLIPBOARD_SELECT_ALL:
      case KeyCodes.CLIPBOARD_PASTE_POPUP:
      case KeyCodes.UNDO:
      case KeyCodes.REDO:
      case KeyCodes.VOICE_INPUT:
      case KeyCodes.IMAGE_MEDIA_POPUP:
      case KeyCodes.ESCAPE:
      case KeyCodes.HOMOPHONE_SEARCH:
      case KeyCodes.CTRL:
      case KeyCodes.CTRL_LOCK:
        return true;
      case KeyCodes.CANCEL:
        handleCloseRequest();
        return true;
      default:
        if (code <= 0) return false;
        if (multiTap > 0) mVault.backspace(false);
        final boolean upper = getInputView() != null && getInputView().isShifted();
        mVault.type(
            new String(Character.toChars(upper ? Character.toUpperCase(code) : code)));
    }
    if (mVault != null && mVault.wantsCapital()) setShiftFor(true);
    return true;
  }

  @Override
  public void onText(Keyboard.Key key, CharSequence text) {
    if (vaultTyping()) mVault.type(text);
    else super.onText(key, text);
  }

  @Override
  public void onTyping(Keyboard.Key key, CharSequence text) {
    if (vaultTyping()) mVault.type(text);
    else super.onTyping(key, text);
  }

  @Override
  public boolean onGestureTypingInputStart(
      int x, int y, com.anysoftkeyboard.keyboards.AnyKeyboard.AnyKey key, long eventTime) {
    return !vaultTyping() && super.onGestureTypingInputStart(x, y, key, eventTime);
  }

  @Override
  public boolean onKeyDown(int keyCode, @NonNull KeyEvent event) {
    if (vaultTyping() && isInputViewShown() && !event.isCtrlPressed() && !event.isAltPressed()) {
      // a real keyboard connected to the phone
      final int c = event.getUnicodeChar();
      if (keyCode == KeyEvent.KEYCODE_DEL) mVault.backspace(false);
      else if (keyCode == KeyEvent.KEYCODE_ENTER || keyCode == KeyEvent.KEYCODE_TAB) mVault.enter();
      else if (c > 0) mVault.type(new String(Character.toChars(c)));
      else return super.onKeyDown(keyCode, event);
      return true;
    }
    return super.onKeyDown(keyCode, event);
  }

  @Override
  public void onDestroy() {
    unregisterReceiver(mScreenOff);
    getSystemService(ClipboardManager.class).removePrimaryClipChangedListener(mVaultClip);
    closeVault();
    super.onDestroy();
  }

  // ------------------------------------------------------------ end of Vault layer

  @Override
  public void onCreate() {
    super.onCreate();
    registerReceiver(mScreenOff, new IntentFilter(Intent.ACTION_SCREEN_OFF));
    getSystemService(ClipboardManager.class).addPrimaryClipChangedListener(mVaultClip);
    if (unlocked()) VaultPanel.cleanFiles(this);
    if (DELAY_SELECTION_UPDATES) mDelayer = new Handler(Looper.getMainLooper());
  }

  @Override
  public void onUpdateSelection(
      int oldSelStart,
      int oldSelEnd,
      int newSelStart,
      int newSelEnd,
      int candidatesStart,
      int candidatesEnd) {
    if (DELAY_SELECTION_UPDATES) {
      mDelayer.postDelayed(
          () ->
              SoftKeyboard.super.onUpdateSelection(
                  oldSelStart, oldSelEnd, newSelStart, newSelEnd, candidatesStart, candidatesEnd),
          1025);
    } else {
      super.onUpdateSelection(
          oldSelStart, oldSelEnd, newSelStart, newSelEnd, candidatesStart, candidatesEnd);
    }
  }

  @Override
  protected String getSettingsInputMethodId() {
    return new ComponentName(getApplication(), SoftKeyboard.class).flattenToShortString();
  }
}
