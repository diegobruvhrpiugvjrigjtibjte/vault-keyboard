package com.vaultsemplice.keyboard;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.math.ec.rfc7748.X25519;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;
import org.json.JSONObject;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Post-quantum key files and vaults, byte-compatible with the website, the CLI and the desktop apps
 * (shared engine: src/engine/vault-engine.mjs, specifications FORMAT-4.md and FORMAT-3.md).
 *
 * VSVLT4PQ (format 4, written by default): hybrid ML-KEM-1024 + X25519, HKDF-SHA-512, AES-256-GCM; recipient,
 * name, type, size and date are inside the encryption (sealed payload).
 * VSVLT3PQ (still opened): hybrid ML-KEM-1024 + X25519 (X-Wing style combiner), HKDF-SHA-512, AES-256-GCM; the header is
 * the associated data of both the file and the wrapped key. Safe as long as either ML-KEM or X25519 holds.
 * VSVLT2PQ: ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM, still created for old ML-KEM-768 public keys so
 * people who have not updated can open it. Every version of every key file is read.
 */
final class PqCrypto {
    static final String HYBRID = "ML-KEM-1024+X25519";
    static final String MLKEM768 = "ML-KEM-768";
    static final byte[] MAGIC = "VSVLT2PQ".getBytes(StandardCharsets.US_ASCII);
    static final byte[] MAGIC3 = "VSVLT3PQ".getBytes(StandardCharsets.US_ASCII);

    static final int PK768 = 1184, SK768 = 2400, CT768 = 1088;
    static final int PK1024 = 1568, SK1024 = 3168, CT1024 = 1568;

    private static final int MAX_HEADER = 64 * 1024;
    private static final long MAX_FILE = 1024L * 1024L * 1024L;
    private static final String PUBLIC_FORMAT = "vault-semplice-public-key";
    private static final String PRIVATE_FORMAT = "vault-semplice-private-key";
    private static final String PROTECTION = "Argon2id+AES-256-GCM";
    private static final byte[] HKDF_INFO_V2 = "Vault Semplice v2 ML-KEM-768 wrapping key".getBytes(StandardCharsets.UTF_8);
    private static final byte[] HKDF_INFO_V3 = "Vault Semplice v3 ML-KEM-1024+X25519 wrapping key".getBytes(StandardCharsets.UTF_8);
    private static final byte[] HKDF_INFO_V4 = "Vault Semplice v4 ML-KEM-1024+X25519 wrapping key".getBytes(StandardCharsets.UTF_8);
    static final byte[] MAGIC4 = Sealed.PQ_MAGIC.getBytes(StandardCharsets.US_ASCII);
    private static final int HYB_AAD = CT1024 + 32 + 32;       // capsule | ephemeral X25519 key | HKDF salt
    private static final int HYB_HEAD = HYB_AAD + 12 + 48 + 12; // ... | wrap nonce | wrapped file key | file nonce

    private PqCrypto() {}

    /** A recipient public key: hybrid (key file version 2) or old ML-KEM-768 (version 1). */
    static final class PublicKey {
        final String algorithm;
        final byte[] publicKey;
        final byte[] x25519PublicKey;
        final String keyId;

        PublicKey(String algorithm, byte[] publicKey, byte[] x25519PublicKey, String keyId) {
            this.algorithm = algorithm;
            this.publicKey = publicKey;
            this.x25519PublicKey = x25519PublicKey;
            this.keyId = keyId;
        }
    }

    /** An unlocked key pair. Holds secrets: call wipe() when done. */
    static final class KeyPair {
        final String algorithm;
        final byte[] publicKey;
        final byte[] secretKey;
        final byte[] x25519PublicKey;
        final byte[] x25519SecretKey;
        final String keyId;

        KeyPair(String algorithm, byte[] publicKey, byte[] secretKey, byte[] x25519PublicKey, byte[] x25519SecretKey, String keyId) {
            this.algorithm = algorithm;
            this.publicKey = publicKey;
            this.secretKey = secretKey;
            this.x25519PublicKey = x25519PublicKey;
            this.x25519SecretKey = x25519SecretKey;
            this.keyId = keyId;
        }

        PublicKey publicPart() {
            return new PublicKey(algorithm, publicKey, x25519PublicKey, keyId);
        }

        void wipe() {
            VaultKdf.wipe(secretKey, x25519SecretKey);
        }
    }

    /** Text of the two key files; the secret key never leaves createKeyFiles. */
    static final class KeyFiles {
        final String publicText;
        final String privateText;
        final String keyId;

        KeyFiles(String publicText, String privateText, String keyId) {
            this.publicText = publicText;
            this.privateText = privateText;
            this.keyId = keyId;
        }
    }

    /** Metadata of a private key file, read without the password. */
    static final class KeyInfo {
        final String keyId;
        final int version;
        final String algorithm;

        KeyInfo(String keyId, int version, String algorithm) {
            this.keyId = keyId;
            this.version = version;
            this.algorithm = algorithm;
        }
    }

    // ------------------------------------------------------------------- keys

    static String keyId(byte[] publicKey) throws Exception {
        return VaultKdf.b64(MessageDigest.getInstance("SHA-256").digest(publicKey));
    }

    static String hybridKeyId(byte[] kemPublic, byte[] x25519Public) throws Exception {
        return keyId(VaultKdf.concat(kemPublic, x25519Public));
    }

    /** FIPS 203 decapsulation key: dkPKE (384k) | ek | H(ek) (32) | z (32). */
    static byte[] publicKeyFromSecret(byte[] secretKey, boolean ml1024) {
        int offset = ml1024 ? 1536 : 1152;
        return Arrays.copyOfRange(secretKey, offset, offset + (ml1024 ? PK1024 : PK768));
    }

    static KeyPair generateKeyPair(String algorithm) throws Exception {
        boolean old = MLKEM768.equals(algorithm);
        MLKEMKeyPairGenerator generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(VaultKdf.RANDOM, old ? MLKEMParameters.ml_kem_768 : MLKEMParameters.ml_kem_1024));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();
        byte[] publicKey = ((MLKEMPublicKeyParameters) pair.getPublic()).getEncoded();
        byte[] secretKey = ((MLKEMPrivateKeyParameters) pair.getPrivate()).getEncoded();
        if (publicKey.length != (old ? PK768 : PK1024) || secretKey.length != (old ? SK768 : SK1024)) {
            throw new IllegalStateException("Unexpected ML-KEM key size");
        }
        if (old) return new KeyPair(MLKEM768, publicKey, secretKey, null, null, keyId(publicKey));
        byte[] xs = new byte[32];
        X25519.generatePrivateKey(VaultKdf.RANDOM, xs);
        byte[] xp = new byte[32];
        X25519.generatePublicKey(xs, 0, xp, 0);
        return new KeyPair(HYBRID, publicKey, secretKey, xp, xs, hybridKeyId(publicKey, xp));
    }

    static String exportPublicKey(PublicKey k) {
        if (MLKEM768.equals(k.algorithm)) {
            return Js.obj("format", PUBLIC_FORMAT, "version", 1, "algorithm", MLKEM768, "keyId", k.keyId, "publicKey", VaultKdf.b64(k.publicKey));
        }
        return Js.obj("format", PUBLIC_FORMAT, "version", 2, "algorithm", HYBRID, "keyId", k.keyId,
            "publicKey", VaultKdf.b64(k.publicKey), "x25519PublicKey", VaultKdf.b64(k.x25519PublicKey));
    }

    static PublicKey importPublicKey(String text) throws VaultException {
        try {
            JSONObject x = Js.object(Js.extractJsonObject(text));
            if (!PUBLIC_FORMAT.equals(Js.getStr(x, "format"))) throw new IllegalArgumentException();
            int v = Js.getInt(x, "version", 0);
            String alg = Js.getStr(x, "algorithm");
            byte[] pub = VaultKdf.unb64(Js.getStr(x, "publicKey"), 4096);
            if (v == 1 && MLKEM768.equals(alg)) {
                String id = keyId(pub);
                if (pub.length != PK768 || !id.equals(Js.getStr(x, "keyId"))) throw new IllegalArgumentException();
                return new PublicKey(MLKEM768, pub, null, id);
            }
            if (v == 2 && HYBRID.equals(alg)) {
                byte[] xp = VaultKdf.unb64(Js.getStr(x, "x25519PublicKey"), 64);
                if (pub.length != PK1024 || xp.length != 32) throw new IllegalArgumentException();
                String id = hybridKeyId(pub, xp);
                if (!id.equals(Js.getStr(x, "keyId"))) throw new IllegalArgumentException();
                return new PublicKey(HYBRID, pub, xp, id);
            }
            throw new IllegalArgumentException();
        } catch (Exception error) {
            throw new VaultException("badPublicKey", "Invalid public key file.");
        }
    }

    private static byte[] privateAad(String keyId) {
        return (PRIVATE_FORMAT + "|3|" + HYBRID + "|" + keyId).getBytes(StandardCharsets.UTF_8);
    }

    /** Encrypts the secret half with a password (Argon2id 64 MiB + AES-256-GCM). Hybrid keys give a version 3 file. */
    static String protectPrivateKey(KeyPair pair, String password) throws Exception {
        byte[] salt = VaultKdf.random(16);
        byte[] nonce = VaultKdf.random(12);
        boolean hybrid = HYBRID.equals(pair.algorithm);
        byte[] key = VaultKdf.argon2id(hybrid ? VaultKdf.nfc(password) : (password == null ? "" : password), salt, VaultKdf.KEY_FILE);
        byte[] secret = hybrid ? VaultKdf.concat(pair.secretKey, pair.x25519SecretKey) : pair.secretKey;
        try {
            byte[] encrypted = VaultKdf.gcm(true, key, nonce, hybrid ? privateAad(pair.keyId) : null, secret);
            return Js.obj("format", PRIVATE_FORMAT, "version", hybrid ? 3 : 2, "keyType", "private-only", "algorithm", pair.algorithm,
                "protection", PROTECTION, "keyId", pair.keyId, "argon2", new Js.Raw(VaultKdf.KEY_FILE.toJson(true)),
                "salt", VaultKdf.b64(salt), "nonce", VaultKdf.b64(nonce), "encryptedPrivateKey", VaultKdf.b64(encrypted));
        } finally {
            VaultKdf.wipe(key);
            if (hybrid) VaultKdf.wipe(secret);
        }
    }

    /** Makes both key files and checks that the private one unlocks, without returning the secret keys. */
    static KeyFiles createKeyFiles(String password) throws Exception {
        if (VaultKdf.nfc(password).length() < 10) throw new VaultException("weakPassword", "The key password must be at least 10 characters.");
        KeyPair pair = generateKeyPair(HYBRID);
        try {
            String publicText = exportPublicKey(pair.publicPart());
            String privateText = protectPrivateKey(pair, password);
            KeyPair check = unlockPrivateKey(privateText, password);
            boolean same = check.keyId.equals(pair.keyId);
            check.wipe();
            if (!same) throw new VaultException("selfTest", "Private key self-test failed.");
            return new KeyFiles(publicText, privateText, pair.keyId);
        } finally {
            pair.wipe();
        }
    }

    static KeyInfo inspectPrivateKey(String text) throws VaultException {
        try {
            JSONObject x = Js.object(Js.extractJsonObject(text));
            int v = Js.getInt(x, "version", 0);
            String alg = Js.getStr(x, "algorithm");
            boolean ok = PRIVATE_FORMAT.equals(Js.getStr(x, "format"))
                && (((v == 1 || v == 2) && MLKEM768.equals(alg)) || (v == 3 && HYBRID.equals(alg)));
            String id = Js.getStr(x, "keyId");
            if (!ok || id == null || (Js.getStr(x, "encryptedPrivateKey") == null && Js.getStr(x, "ciphertext") == null)) throw new IllegalArgumentException();
            return new KeyInfo(id, v, alg);
        } catch (Exception error) {
            throw new VaultException("badPrivateKey", "Invalid private key file.");
        }
    }

    private static VaultException unlockFailed() {
        return new VaultException("unlock", "Unable to unlock key or file.");
    }

    /** Returns the unlocked key pair of a .vspriv file (any version), or throws if the password or file is wrong. */
    static KeyPair unlockPrivateKey(String text, String password) throws Exception {
        KeyInfo info = inspectPrivateKey(text);
        JSONObject x = Js.object(Js.extractJsonObject(text));
        if (!PROTECTION.equals(Js.getStr(x, "protection"))) throw unlockFailed();
        VaultKdf.Argon2 p = VaultKdf.Argon2.fromJson(x.optJSONObject("argon2"));
        byte[] salt;
        byte[] nonce;
        byte[] encrypted;
        try {
            salt = VaultKdf.unb64(Js.getStr(x, "salt"), 64);
            nonce = VaultKdf.unb64(Js.getStr(x, "nonce"), 16);
            String field = Js.getStr(x, "encryptedPrivateKey");
            encrypted = VaultKdf.unb64(field != null ? field : Js.getStr(x, "ciphertext"), 8192);
        } catch (VaultException error) {
            throw unlockFailed();
        }
        boolean hybrid = HYBRID.equals(info.algorithm);
        for (String candidate : VaultKdf.tolerantCandidates(password)) {
            byte[] derived = VaultKdf.argon2id(candidate, salt, p);
            byte[] secret = null;
            try {
                secret = VaultKdf.gcm(false, derived, nonce, hybrid ? privateAad(info.keyId) : null, encrypted);
                if (hybrid) {
                    if (secret.length != SK1024 + 32) continue;
                    byte[] sk = Arrays.copyOfRange(secret, 0, SK1024);
                    byte[] xs = Arrays.copyOfRange(secret, SK1024, SK1024 + 32);
                    byte[] pub = publicKeyFromSecret(sk, true);
                    byte[] xp = new byte[32];
                    X25519.generatePublicKey(xs, 0, xp, 0);
                    if (!hybridKeyId(pub, xp).equals(info.keyId)) {
                        VaultKdf.wipe(sk, xs);
                        continue;
                    }
                    return new KeyPair(HYBRID, pub, sk, xp, xs, info.keyId);
                }
                if (secret.length != SK768) continue;
                byte[] pub768 = publicKeyFromSecret(secret, false);
                String stored = Js.getStr(x, "publicKey");
                if (stored != null && !stored.equals(VaultKdf.b64(pub768))) continue;
                if (!keyId(pub768).equals(info.keyId)) continue;
                byte[] keep = secret;
                secret = null;
                return new KeyPair(MLKEM768, pub768, keep, null, null, info.keyId);
            } catch (javax.crypto.AEADBadTagException wrongForm) {
                // wrong password form: try the next one
            } finally {
                VaultKdf.wipe(derived, secret);
            }
        }
        throw unlockFailed();
    }

    // ------------------------------------------------------------------ vaults

    static boolean isPostQuantum(byte[] bytes) {
        return VaultCrypto.startsWith(bytes, "VSVLT2PQ", 12) || VaultCrypto.startsWith(bytes, "VSVLT3PQ", 12) || VaultCrypto.startsWith(bytes, Sealed.PQ_MAGIC, 12);
    }

    private static String headerV2(String keyId, String fileName, String mime, int size) {
        return Js.obj("version", 2, "mode", "post-quantum", "headerAuthentication", "AES-GCM-AAD",
            "algorithms", new Js.Raw(Js.obj("kem", MLKEM768, "kdf", "HKDF-SHA-256", "content", "AES-256-GCM", "wrap", "AES-256-GCM")),
            "recipientKeyId", keyId, "fileName", fileName, "mimeType", mime, "createdAt", Js.now(), "originalSize", size,
            "lengths", new Js.Raw(Js.obj("kemCiphertext", CT768, "hkdfSalt", 32, "wrapNonce", 12, "wrappedKey", 48, "fileNonce", 12, "ciphertext", size + 16)));
    }

    private static String headerV3(String keyId, String fileName, String mime, int size) {
        return Js.obj("version", 3, "mode", "post-quantum", "headerAuthentication", "AES-GCM-AAD",
            "algorithms", new Js.Raw(Js.obj("kem", HYBRID, "kdf", "HKDF-SHA-512", "content", "AES-256-GCM", "wrap", "AES-256-GCM")),
            "recipientKeyId", keyId, "fileName", fileName, "mimeType", mime, "createdAt", Js.now(), "originalSize", size,
            "lengths", new Js.Raw(Js.obj("kemCiphertext", CT1024, "ephemeralPublicKey", 32, "hkdfSalt", 32, "wrapNonce", 12, "wrappedKey", 48, "fileNonce", 12, "ciphertext", size + 16)));
    }

    private static byte[] container(byte[] magic, byte[] header, byte[]... parts) {
        int n = 12 + header.length;
        for (byte[] p : parts) n += p.length;
        ByteBuffer out = ByteBuffer.allocate(n);
        out.put(magic);
        out.putInt(header.length);
        out.put(header);
        for (byte[] p : parts) out.put(p);
        return out.array();
    }

    /**
     * Hybrid ML-KEM-1024 + X25519 seal, shared by VSVLT4PQ and Core Lock 3 layers. "lead" is bound as associated
     * data with the capsule, the ephemeral key and the HKDF salt; it is written in front only when writeLead.
     */
    static byte[] hybridSeal(byte[] plain, byte[] kemPublic, byte[] xPublic, byte[] lead, byte[] info, boolean writeLead) throws Exception {
        byte[] fileKey = VaultKdf.random(32);
        byte[] fileNonce = VaultKdf.random(12);
        byte[] wrapNonce = VaultKdf.random(12);
        byte[] hkdfSalt = VaultKdf.random(32);
        byte[] shared = null;
        byte[] ecdh = null;
        byte[] eph = null;
        byte[] ikm = null;
        byte[] wrapKey = null;
        try {
            SecretWithEncapsulation enc = new MLKEMGenerator(VaultKdf.RANDOM).generateEncapsulated(new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_1024, kemPublic));
            shared = enc.getSecret();
            byte[] kemCt = enc.getEncapsulation();
            if (kemCt.length != CT1024) throw new IllegalStateException("Unexpected ML-KEM ciphertext size");
            eph = new byte[32];
            X25519.generatePrivateKey(VaultKdf.RANDOM, eph);
            byte[] ephPub = new byte[32];
            X25519.generatePublicKey(eph, 0, ephPub, 0);
            ecdh = new byte[32];
            if (!X25519.calculateAgreement(eph, 0, xPublic, 0, ecdh, 0)) throw new VaultException("badPublicKey", "Invalid public key.");
            byte[] aad = VaultKdf.concat(lead, kemCt, ephPub, hkdfSalt);
            ikm = VaultKdf.concat(shared, ecdh, ephPub, xPublic, kemCt);
            wrapKey = VaultKdf.hkdf32("HmacSHA512", ikm, hkdfSalt, info);
            byte[] wrapped = VaultKdf.gcm(true, wrapKey, wrapNonce, aad, fileKey);
            byte[] ct = VaultKdf.gcm(true, fileKey, fileNonce, aad, plain);
            return VaultKdf.concat(writeLead ? lead : new byte[0], kemCt, ephPub, hkdfSalt, wrapNonce, wrapped, fileNonce, ct);
        } finally {
            VaultKdf.wipe(fileKey, shared, ecdh, eph, ikm, wrapKey);
        }
    }

    /** Opens hybridSeal output from offset. A key that is not the recipient's fails with keyMismatch. */
    static byte[] hybridOpen(byte[] u, int offset, byte[] lead, KeyPair key, byte[] info) throws Exception {
        if (!HYBRID.equals(key.algorithm) || key.x25519SecretKey == null) throw mismatch();
        if (u.length < offset + HYB_HEAD + 16) throw new VaultException("invalid", "Invalid vault.");
        byte[] kemCt = Arrays.copyOfRange(u, offset, offset + CT1024);
        byte[] ephPub = Arrays.copyOfRange(u, offset + CT1024, offset + CT1024 + 32);
        byte[] hkdfSalt = Arrays.copyOfRange(u, offset + CT1024 + 32, offset + HYB_AAD);
        byte[] wrapNonce = Arrays.copyOfRange(u, offset + HYB_AAD, offset + HYB_AAD + 12);
        byte[] wrapped = Arrays.copyOfRange(u, offset + HYB_AAD + 12, offset + HYB_AAD + 60);
        byte[] fileNonce = Arrays.copyOfRange(u, offset + HYB_AAD + 60, offset + HYB_HEAD);
        byte[] aad = VaultKdf.concat(lead, Arrays.copyOfRange(u, offset, offset + HYB_AAD));
        byte[] shared = null;
        byte[] ecdh = null;
        byte[] ikm = null;
        byte[] wrapKey = null;
        byte[] fileKey = null;
        try {
            try {
                shared = new MLKEMExtractor(new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, key.secretKey)).extractSecret(kemCt);
            } catch (RuntimeException badKey) {
                throw mismatch();
            }
            ecdh = new byte[32];
            if (!X25519.calculateAgreement(key.x25519SecretKey, 0, ephPub, 0, ecdh, 0)) throw mismatch();
            byte[] xPub = key.x25519PublicKey;
            if (xPub == null || xPub.length != 32) {
                xPub = new byte[32];
                X25519.generatePublicKey(key.x25519SecretKey, 0, xPub, 0);
            }
            ikm = VaultKdf.concat(shared, ecdh, ephPub, xPub, kemCt);
            wrapKey = VaultKdf.hkdf32("HmacSHA512", ikm, hkdfSalt, info);
            try {
                fileKey = VaultKdf.gcm(false, wrapKey, wrapNonce, aad, wrapped);
            } catch (javax.crypto.AEADBadTagException wrongKey) {
                throw mismatch();
            }
            try {
                return VaultKdf.gcm(false, fileKey, fileNonce, aad, Arrays.copyOfRange(u, offset + HYB_HEAD, u.length));
            } catch (javax.crypto.AEADBadTagException modified) {
                throw unlockFailed();
            }
        } finally {
            VaultKdf.wipe(shared, ecdh, ikm, wrapKey, fileKey);
        }
    }

    private static VaultException mismatch() {
        return new VaultException("keyMismatch", "This private key is not the one the vault was made for.");
    }

    /** Encrypts for a recipient: hybrid keys give a sealed VSVLT4PQ file, old ML-KEM-768 keys VSVLT2PQ. */
    static byte[] encrypt(byte[] bytes, String fileName, String mimeType, PublicKey recipient) throws Exception {
        return encrypt(bytes, fileName, mimeType, recipient, false);
    }

    /** formatV3 writes the old VSVLT3PQ (readable header): only for tests, sample files and Core Lock 2 layers. */
    static byte[] encrypt(byte[] bytes, String fileName, String mimeType, PublicKey recipient, boolean formatV3) throws Exception {
        if (bytes.length > MAX_FILE) throw new VaultException("tooLarge", "File too large.");
        String name = fileName == null ? "" : fileName;
        String mime = mimeType == null || mimeType.isEmpty() ? "application/octet-stream" : mimeType;
        if (HYBRID.equals(recipient.algorithm) && !formatV3) {
            byte[] plain = Sealed.seal(Js.obj("fileName", name, "mimeType", mime, "size", bytes.length, "createdAt", Js.now()), bytes);
            try {
                return hybridSeal(plain, recipient.publicKey, recipient.x25519PublicKey, MAGIC4, HKDF_INFO_V4, true);
            } finally {
                VaultKdf.wipe(plain);
            }
        }
        byte[] fileKey = VaultKdf.random(32);
        byte[] fileNonce = VaultKdf.random(12);
        byte[] wrapNonce = VaultKdf.random(12);
        byte[] hkdfSalt = VaultKdf.random(32);
        byte[] shared = null;
        byte[] ecdh = null;
        byte[] eph = null;
        byte[] ikm = null;
        byte[] wrapKey = null;
        try {
            boolean hybrid = HYBRID.equals(recipient.algorithm);
            MLKEMParameters params = hybrid ? MLKEMParameters.ml_kem_1024 : MLKEMParameters.ml_kem_768;
            SecretWithEncapsulation enc = new MLKEMGenerator(VaultKdf.RANDOM).generateEncapsulated(new MLKEMPublicKeyParameters(params, recipient.publicKey));
            shared = enc.getSecret();
            byte[] kemCt = enc.getEncapsulation();
            if (kemCt.length != (hybrid ? CT1024 : CT768)) throw new IllegalStateException("Unexpected ML-KEM ciphertext size");
            if (!hybrid) {
                byte[] hb2 = headerV2(recipient.keyId, name, mime, bytes.length).getBytes(StandardCharsets.UTF_8);
                if (hb2.length > MAX_HEADER) throw new VaultException("invalid", "Header too large.");
                byte[] file2 = VaultKdf.gcm(true, fileKey, fileNonce, hb2, bytes);
                wrapKey = VaultKdf.hkdf32("HmacSHA256", shared, hkdfSalt, HKDF_INFO_V2);
                byte[] wrapped2 = VaultKdf.gcm(true, wrapKey, wrapNonce, hb2, fileKey);
                return container(MAGIC, hb2, kemCt, hkdfSalt, wrapNonce, wrapped2, fileNonce, file2);
            }
            eph = new byte[32];
            X25519.generatePrivateKey(VaultKdf.RANDOM, eph);
            byte[] ephPub = new byte[32];
            X25519.generatePublicKey(eph, 0, ephPub, 0);
            ecdh = new byte[32];
            if (!X25519.calculateAgreement(eph, 0, recipient.x25519PublicKey, 0, ecdh, 0)) throw new VaultException("badPublicKey", "Invalid public key.");
            byte[] hb = headerV3(recipient.keyId, name, mime, bytes.length).getBytes(StandardCharsets.UTF_8);
            if (hb.length > MAX_HEADER) throw new VaultException("invalid", "Header too large.");
            ikm = VaultKdf.concat(shared, ecdh, ephPub, recipient.x25519PublicKey, kemCt);
            byte[] file = VaultKdf.gcm(true, fileKey, fileNonce, hb, bytes);
            wrapKey = VaultKdf.hkdf32("HmacSHA512", ikm, hkdfSalt, HKDF_INFO_V3);
            byte[] wrapped = VaultKdf.gcm(true, wrapKey, wrapNonce, hb, fileKey);
            return container(MAGIC3, hb, kemCt, ephPub, hkdfSalt, wrapNonce, wrapped, fileNonce, file);
        } finally {
            VaultKdf.wipe(fileKey, shared, ecdh, eph, ikm, wrapKey);
        }
    }

    private static final class Parsed {
        int version;
        JSONObject header;
        byte[] headerBytes;
        final Map<String, byte[]> parts = new LinkedHashMap<>();
    }

    private static Parsed parse(byte[] b) throws VaultException {
        boolean v3 = VaultCrypto.startsWith(b, "VSVLT3PQ", 12);
        boolean v2 = VaultCrypto.startsWith(b, "VSVLT2PQ", 12);
        if (!v2 && !v3) throw new VaultException("unsupported", "Unsupported vault.");
        try {
            long n = ByteBuffer.wrap(b, 8, 4).getInt() & 0xFFFFFFFFL;
            if (n <= 0 || n > MAX_HEADER || 12 + n > b.length) throw new IllegalArgumentException();
            byte[] hb = Arrays.copyOfRange(b, 12, 12 + (int) n);
            JSONObject h = Js.object(new String(hb, StandardCharsets.UTF_8));
            JSONObject a = h.optJSONObject("algorithms");
            boolean good = v3
                ? Integer.valueOf(3).equals(Js.getInt(h, "version")) && HYBRID.equals(Js.getStr(a, "kem")) && "HKDF-SHA-512".equals(Js.getStr(a, "kdf"))
                : Integer.valueOf(2).equals(Js.getInt(h, "version")) && MLKEM768.equals(Js.getStr(a, "kem")) && "HKDF-SHA-256".equals(Js.getStr(a, "kdf"));
            if (!good || !"post-quantum".equals(Js.getStr(h, "mode")) || !"AES-256-GCM".equals(Js.getStr(a, "content"))) throw new IllegalArgumentException();
            if (!Js.isNull(h, "headerAuthentication") && !"AES-GCM-AAD".equals(Js.getStr(h, "headerAuthentication"))) throw new IllegalArgumentException();
            String[] names = v3
                ? new String[] {"kemCiphertext", "ephemeralPublicKey", "hkdfSalt", "wrapNonce", "wrappedKey", "fileNonce"}
                : new String[] {"kemCiphertext", "hkdfSalt", "wrapNonce", "wrappedKey", "fileNonce"};
            int[] sizes = v3 ? new int[] {CT1024, 32, 32, 12, 48, 12} : new int[] {CT768, 32, 12, 48, 12};
            JSONObject l = h.optJSONObject("lengths");
            if (l == null || l.length() != names.length + 1) throw new IllegalArgumentException();
            long sum = 0;
            for (int i = 0; i < names.length; i++) {
                if (!Integer.valueOf(sizes[i]).equals(Js.getInt(l, names[i]))) throw new IllegalArgumentException();
                sum += sizes[i];
            }
            Long ctLen = Js.getLong(l, "ciphertext");
            Long original = Js.getLong(h, "originalSize");
            if (ctLen == null || original == null || ctLen < 16 || ctLen > MAX_FILE + 16 || original != ctLen - 16) throw new IllegalArgumentException();
            if (12 + n + sum + ctLen != b.length) throw new IllegalArgumentException();
            Parsed p = new Parsed();
            p.version = v3 ? 3 : 2;
            p.header = h;
            p.headerBytes = hb;
            int o = 12 + (int) n;
            for (int i = 0; i < names.length; i++) {
                p.parts.put(names[i], Arrays.copyOfRange(b, o, o + sizes[i]));
                o += sizes[i];
            }
            p.parts.put("ciphertext", Arrays.copyOfRange(b, o, o + (int) (long) ctLen));
            return p;
        } catch (Exception error) {
            throw new VaultException("invalid", "Invalid or unsupported post-quantum vault.");
        }
    }

    /** Header of a post-quantum vault (fileName, mimeType, recipientKeyId, algorithms...), plus "containerVersion". */
    static JSONObject header(byte[] container) throws Exception {
        if (VaultCrypto.startsWith(container, Sealed.PQ_MAGIC, 8)) {
            if (container.length < 8 + HYB_HEAD + 16 + 4) throw new VaultException("invalid", "Invalid or unsupported post-quantum vault.");
            JSONObject h = new JSONObject();
            h.put("version", 4);
            h.put("containerVersion", 4);
            h.put("mode", "post-quantum");
            h.put("sealed", true);
            h.put("algorithms", new JSONObject(Js.obj("kem", HYBRID, "kdf", "HKDF-SHA-512", "content", "AES-256-GCM", "wrap", "AES-256-GCM")));
            return h;
        }
        Parsed p = parse(container);
        JSONObject h = new JSONObject();
        Iterator<String> keys = p.header.keys();
        while (keys.hasNext()) {
            String k = keys.next();
            h.put(k, p.header.opt(k));
        }
        h.put("containerVersion", p.version);
        return h;
    }

    /** Decrypts with an unlocked key. Does not wipe the key. */
    static VaultCrypto.DecryptedVault decrypt(byte[] container, KeyPair key) throws Exception {
        if (VaultCrypto.startsWith(container, Sealed.PQ_MAGIC, 8)) {
            header(container);
            byte[] plain4 = hybridOpen(container, 8, MAGIC4, key, HKDF_INFO_V4);
            try {
                Sealed.Opened o = Sealed.unseal(plain4);
                o.meta.put("formatVersion", 4);
                String n = Js.getStr(o.meta, "fileName");
                String m = Js.getStr(o.meta, "mimeType");
                VaultCrypto.DecryptedVault out = new VaultCrypto.DecryptedVault(o.data, n == null || n.isEmpty() ? "file" : n, m == null || m.isEmpty() ? "application/octet-stream" : m, 4);
                out.meta = o.meta;
                return out;
            } finally {
                VaultKdf.wipe(plain4);
            }
        }
        Parsed c = parse(container);
        if (!key.keyId.equals(Js.getStr(c.header, "recipientKeyId"))) throw unlockFailed();
        byte[] shared = null;
        byte[] ecdh = null;
        byte[] ikm = null;
        byte[] wrapKey = null;
        byte[] fileKey = null;
        try {
            Map<String, byte[]> P = c.parts;
            byte[] plain;
            if (c.version == 3) {
                if (!HYBRID.equals(key.algorithm) || key.x25519SecretKey == null) throw unlockFailed();
                shared = new MLKEMExtractor(new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, key.secretKey)).extractSecret(P.get("kemCiphertext"));
                ecdh = new byte[32];
                if (!X25519.calculateAgreement(key.x25519SecretKey, 0, P.get("ephemeralPublicKey"), 0, ecdh, 0)) throw unlockFailed();
                byte[] xPub = key.x25519PublicKey;
                if (xPub == null) {
                    xPub = new byte[32];
                    X25519.generatePublicKey(key.x25519SecretKey, 0, xPub, 0);
                }
                ikm = VaultKdf.concat(shared, ecdh, P.get("ephemeralPublicKey"), xPub, P.get("kemCiphertext"));
                wrapKey = VaultKdf.hkdf32("HmacSHA512", ikm, P.get("hkdfSalt"), HKDF_INFO_V3);
                fileKey = VaultKdf.gcm(false, wrapKey, P.get("wrapNonce"), c.headerBytes, P.get("wrappedKey"));
                plain = VaultKdf.gcm(false, fileKey, P.get("fileNonce"), c.headerBytes, P.get("ciphertext"));
            } else {
                if (!MLKEM768.equals(key.algorithm)) throw unlockFailed();
                shared = new MLKEMExtractor(new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, key.secretKey)).extractSecret(P.get("kemCiphertext"));
                wrapKey = VaultKdf.hkdf32("HmacSHA256", shared, P.get("hkdfSalt"), HKDF_INFO_V2);
                byte[] aad = c.headerBytes;
                try {
                    fileKey = VaultKdf.gcm(false, wrapKey, P.get("wrapNonce"), aad, P.get("wrappedKey"));
                } catch (javax.crypto.AEADBadTagException firstFiles) {
                    if (!Js.isNull(c.header, "headerAuthentication")) throw firstFiles;
                    aad = null; // the first version 2 containers had no associated data
                    fileKey = VaultKdf.gcm(false, wrapKey, P.get("wrapNonce"), null, P.get("wrappedKey"));
                }
                plain = VaultKdf.gcm(false, fileKey, P.get("fileNonce"), aad, P.get("ciphertext"));
            }
            String name = Js.getStr(c.header, "fileName");
            String mime = Js.getStr(c.header, "mimeType");
            return new VaultCrypto.DecryptedVault(plain, name == null || name.isEmpty() ? "file" : name, mime == null || mime.isEmpty() ? "application/octet-stream" : mime, c.version);
        } catch (VaultException error) {
            throw error;
        } catch (Exception error) {
            throw unlockFailed();
        } finally {
            VaultKdf.wipe(shared, ecdh, ikm, wrapKey, fileKey);
        }
    }

    /** Unlock + decrypt in one call: the secret key exists only inside this method and is wiped before it returns. */
    static VaultCrypto.DecryptedVault open(byte[] container, String privateKeyText, String password) throws Exception {
        JSONObject header = header(container);
        KeyInfo info = inspectPrivateKey(privateKeyText);
        // format 4 does not show the recipient: a wrong key is found when its capsule does not open
        boolean wrong = Integer.valueOf(4).equals(Js.getInt(header, "containerVersion"))
            ? !HYBRID.equals(info.algorithm)
            : !info.keyId.equals(Js.getStr(header, "recipientKeyId"));
        if (wrong) {
            throw new VaultException("keyMismatch", "This private key is not the one the vault was made for.");
        }
        KeyPair key = unlockPrivateKey(privateKeyText, password);
        try {
            return decrypt(container, key);
        } finally {
            key.wipe();
        }
    }
}
