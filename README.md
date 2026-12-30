<p align="center"><img src="docs/screens/icon.png" width="96" height="96" alt="Vault Keyboard icon"></p>

<h1 align="center">Vault Keyboard</h1>

<p align="center">An Android keyboard with a lock on it: encrypt and open messages, photos, files and QR codes<br>without leaving the chat you are writing in.</p>

<p align="center">
  <a href="https://github.com/diegobruvhrpiugvjrigjtibjte/vault-keyboard/releases/download/v1.0.1/VaultKeyboard-1.0.1-Android.apk"><b>Download the APK (1.0.1)</b></a> ·
  <a href="https://vaultsemplice.com/keyboard">Website</a> ·
  <a href="README.it.md">Italiano</a> ·
  <a href="NOTICE.md">Notices</a>
</p>

Vault Keyboard is a normal keyboard for every app, based on [AnySoftKeyboard](https://github.com/AnySoftKeyboard/AnySoftKeyboard), with the encryption of [Vault Semplice](https://vaultsemplice.com) built in. The lock at the left of the suggestions opens a panel over the keys. What it creates opens in the other Vault Semplice apps, and it opens what they create. It has no account and no internet permission.

<p align="center">
  <img src="docs/screens/en-light-kb.png" width="200" alt="The keyboard in a chat, with the Open button for the encrypted message just copied">
  <img src="docs/screens/en-light-panel.png" width="200" alt="The Vault panel over the keys">
  <img src="docs/screens/en-light-text.png" width="200" alt="Encrypting a message">
  <img src="docs/screens/en-light-open.png" width="200" alt="A decrypted message with the encrypted reply button">
</p>

## What it does

- **Encrypted messages.** Write in the panel, tap *Encrypt and send*: the chat app only ever receives the encrypted text. To read one, copy it: the lock becomes *Open*. *Reply encrypted* continues with the same password or person.
- **Photos.** Encrypt an image in the clipboard, one from the gallery, or take one that never reaches the gallery. Place, date and camera are removed from the photo unless you ask to keep them.
- **Files.** Encrypt any file up to 64 MB into a `.vault` and put it straight into the chat (in apps that accept files from the keyboard), share it or save it. Open `.vault` files from the clipboard, from storage or from *Share*.
- **Vault QR.** Create a QR code whose text, link or Wi-Fi access appears only with a password. Read QR codes with the camera or from an image; links are shown before they are opened.
- **Contacts and keys.** Save people with a shared password or with their post-quantum public key, create or import your own key, compare security codes by voice.
- **Options.** Three strengths against guessing, expiry, number of opens, Core Lock with a separate recovery document.
- **Passwords.** A generator with length and symbols, straight into the field you are filling in.
- **From other apps.** Select text and choose *Vault* in the menu, or share any file to *Vault*.
- **A complete keyboard.** Suggestions, correction, gestures, number row, clipboard, backup and all the settings of AnySoftKeyboard. Italian, English, Spanish, French and German are in the app.
- **The emoji of Android 17** (Unicode 17, Noto 3D), drawn by a font inside the app, also on older phones. Other people see the emoji of their own phone.
- **Light, dark, black or your own colours.** Panel in English and Italian.

<p align="center">
  <img src="docs/screens/en-dark-kb.png" width="200" alt="Dark theme">
  <img src="docs/screens/en-dark-panel.png" width="200" alt="The Vault panel, dark">
  <img src="docs/screens/en-dark-qr.png" width="200" alt="A Vault QR code just created">
  <img src="docs/screens/en-dark-emoji.png" width="200" alt="The emoji page">
</p>

## Encryption

The code is the one of the main Vault Semplice Android app, tested on the same sample files as the other apps.

| | |
|---|---|
| Password vaults and messages | format 4: Argon2id 64 MiB with 3, 6 or 10 passes, AES-256-GCM, no readable metadata |
| For someone's key | ML-KEM-1024 + X25519 hybrid, HKDF-SHA-512, AES-256-GCM |
| Core Lock | 50 to 1000 layers and a recovery document protected by its own password |
| QR codes | Vault QR (VQR1) |
| Older vaults | formats 1, 2 and 3, Core Lock 1 and 2, and the old encrypted text still open |

File format: [FORMAT-4.md](https://github.com/diegobruvhrpiugvjrigjtibjte/vault-semplice/blob/main/docs/FORMAT-4.md).

## Privacy

- **No internet permission**: the keyboard cannot send what you type anywhere. There is no account, no analytics, no crash report.
- The panel has its own text field: the app you are in receives only the encrypted result.
- The last password is kept in memory for 10 minutes or until the screen turns off; you can switch this off. Passwords and keys you choose to remember are encrypted with the Android Keystore.
- What you copy after decrypting is removed from the clipboard after one minute.
- The panel cannot be captured in screenshots. The keyboard's data is not included in Android's cloud backup.
- Permissions: vibration; the user dictionary; contacts, only if you turn on name suggestions.

## Install

1. Download [VaultKeyboard-1.0.1-Android.apk](https://github.com/diegobruvhrpiugvjrigjtibjte/vault-keyboard/releases/download/v1.0.1/VaultKeyboard-1.0.1-Android.apk) on the phone and open it.
2. Open Vault Keyboard, tap *Turn it on* and enable it in the list. Android shows the same warning for every keyboard.
3. Tap *Choose it as my keyboard*.

Android 10 or newer. The SHA-256 of the APK is in [SHA256SUMS.txt](https://github.com/diegobruvhrpiugvjrigjtibjte/vault-keyboard/releases/download/v1.0.1/SHA256SUMS.txt). The SHA-256 of the signing certificate is
`7f:1c:26:31:db:aa:8f:13:f8:44:f8:62:14:e0:dd:f0:01:1b:46:f0:23:d8:2a:3f:8b:b9:f3:8e:d1:0e:7c:de`.

## Limits

- **A forgotten password or a lost private key cannot be recovered.** Save a copy of your key.
- Expiry and number of opens are respected by the Vault Semplice apps; they are not a cryptographic guarantee against someone who copies the file and changes the clock or the program.
- The other person needs a Vault Semplice app, the website or this keyboard to open what you send.
- Some apps do not accept images or files from a keyboard: then use *Share*. Some apps shorten very long messages: send a file instead.
- An app that is allowed to read the screen (accessibility) can see a message while it is open.
- Files are handled in memory, up to 64 MB. For larger ones use the Vault Semplice app.
- Version 1.0.1 was checked with automated tests; version 1.0.0, with the same interface, also on Android 10 and Android 17 emulators. Neither was tried on real phones yet.

## Build

```
./gradlew :ime:vault:testDebugUnitTest :ime:app:assembleDebug
./gradlew :ime:app:assembleRelease   # outputs/apk/ime_release.apk
```

JDK 21 and the Android SDK. The release is signed with the key described in `~/.config/vault-keyboard/keystore.properties`; use your own.

| Where | What |
|---|---|
| `ime/vault` | panel, encryption, QR codes, contacts, keys, home screen |
| `ime/app/.../SoftKeyboard.java` | where the panel meets the keyboard |
| `tools-vault` | scripts for themes, icons and the emoji font |
| everything else | AnySoftKeyboard |

## License

Two licenses, explained in [NOTICE.md](NOTICE.md):

- everything that comes from AnySoftKeyboard: [Apache License 2.0](LICENSE), Copyright Menny Even-Danan and the AnySoftKeyboard contributors. They do not make or endorse this version;
- the Vault Semplice part (`ime/vault`, `tools-vault`, name and icon): Copyright 2026 Diego Lacarbonara, public code under the [PolyForm Noncommercial License 1.0.0](LICENSE-VAULT.md) with [additional permissions](PERMISSIONS.md). The official app is free for everyone, also for work. Putting this part in a product that makes money needs a [commercial license](COMMERCIAL.md).

Security reports: [SECURITY.md](SECURITY.md).
