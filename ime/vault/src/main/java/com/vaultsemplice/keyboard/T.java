package com.vaultsemplice.keyboard;

import java.util.Locale;

/** The two languages of the Vault screens: Italian phones read Italian, everybody else English. */
public final class T {
    private T() {}

    public static boolean italian() {
        return "it".equals(Locale.getDefault().getLanguage());
    }

    public static String t(String en, String it) {
        return italian() ? it : en;
    }

    /** Message for an error of the vault engine (same codes as the website). */
    static String error(Throwable e) {
        if (e instanceof OutOfMemoryError) return t("Not enough memory on this phone for this content.", "La memoria del telefono non basta per questo contenuto.");
        if (!(e instanceof VaultException)) return t("The file is damaged or is not a vault.", "Il file è danneggiato o non è un vault.");
        switch (((VaultException) e).code) {
            case "auth":
            case "wrong_password": return t("Wrong password, or the content was modified.", "Password errata, oppure il contenuto è stato modificato.");
            case "unlock": return t("Wrong key password.", "Password della chiave errata.");
            case "expired": return t("This vault has expired.", "Questo vault è scaduto.");
            case "maxOpens": return t("The open limit has been reached.", "Il limite di aperture è stato raggiunto.");
            case "keyMismatch": return t("None of your keys opens this vault: it was made for someone else.", "Nessuna delle tue chiavi apre questo vault: è stato creato per un'altra persona.");
            case "badPrivateKey": return t("This is not a Vault Semplice private key.", "Questa non è una chiave privata di Vault Semplice.");
            case "badPublicKey": return t("This is not a valid Vault Semplice public key.", "Questa non è una chiave pubblica valida di Vault Semplice.");
            case "recapPassword": return t("Wrong password of the recovery document.", "Password del documento di recupero errata.");
            case "recapMismatch": return t("This recovery document belongs to another vault.", "Questo documento di recupero appartiene a un altro vault.");
            case "weakPassword":
            case "weak_password":
            case "short_password": return t("Use at least 10 characters.", "Usa almeno 10 caratteri.");
            case "too_long": return t("Too long for a QR code: 500 bytes at most.", "Troppo lungo per un QR code: al massimo 500 byte.");
            case "tooLarge": return t("The file is too large.", "Il file è troppo grande.");
            case "unsupported": return t("Made by a newer version of Vault Semplice: update the keyboard.", "Creato da una versione più recente di Vault Semplice: aggiorna la tastiera.");
            case "read": return e.getMessage();
            default: return t("The content is damaged or is not a vault.", "Il contenuto è danneggiato o non è un vault.");
        }
    }
}
