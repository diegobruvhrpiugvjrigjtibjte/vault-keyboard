package com.vaultsemplice.keyboard;

/**
 * Error of the vault engine with the same codes as the website, the CLI and the desktop apps
 * (invalid, unsupported, auth, expired, expiry, maxOpens, tooLarge, weakPassword, badPublicKey,
 * badPrivateKey, unlock, keyMismatch, selfTest, recapPassword, recapMismatch).
 */
final class VaultException extends Exception {
    final String code;

    VaultException(String code, String message) {
        super(message);
        this.code = code;
    }
}
