package com.vaultsemplice.keyboard;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Iterator;
import java.util.Map;
import java.util.UUID;

/**
 * Password vaults in the same formats as the website, the CLI and the desktop apps (shared engine:
 * src/engine/vault-engine.mjs, specifications FORMAT-4.md and FORMAT-3.md).
 *
 * Creates format 4 (VSVLT4PW): Argon2id (64 MiB, 3/6/10 passes) + AES-256-GCM; name, type, size, dates
 * and limits are sealed inside the encryption, only the magic and the Argon2id cost are readable.
 * Opens format 4, format 3, format 2 and 1 ("secure-vault-web", PBKDF2 with the iterations written in the file)
 * and the old text vaults.
 */
final class VaultCrypto {
    static final String FORMAT_V3 = "vault-semplice";
    static final String FORMAT_V2 = "secure-vault-web";
    static final String LEGACY_TEXT_FORMAT = "vault-semplice-text";
    static final String FORMAT = FORMAT_V3;
    static final int DEFAULT_PBKDF2_ITERATIONS = 250000;
    private static final int MAX_PBKDF2_ITERATIONS = 10000000;
    private static final int MAX_HEADER = 64 * 1024;
    private static final long MAX_FILE = 1024L * 1024L * 1024L;

    /** Security levels: memory stays at 64 MiB so every phone opens every level; the passes change. */
    static final String[] LEVELS = {"standard", "alta", "massima"};

    static VaultKdf.Argon2 level(String name) {
        switch (normalizeLevel(name)) {
            case "alta": return new VaultKdf.Argon2(65536, 6, 1);
            case "massima": return new VaultKdf.Argon2(65536, 10, 1);
            default: return new VaultKdf.Argon2(65536, 3, 1);
        }
    }

    static String normalizeLevel(String name) {
        if ("alta".equals(name) || "high".equals(name)) return "alta";
        if ("massima".equals(name) || "maximum".equals(name) || "max".equals(name)) return "massima";
        return "standard";
    }

    // Version 2 authenticated header: names and order are part of the format. A field missing from the
    // vault is skipped, the same way JSON.stringify drops undefined properties. openCount is excluded.
    private static final String[] V2_AAD_FIELDS = {
        "version", "format", "algorithm", "keyLength", "requestedKeyLength",
        "iterations", "securityLevel", "id", "fileName", "mimeType", "size",
        "createdAt", "expiresAt", "maxOpens", "ownerUid", "salt", "iv",
    };

    private VaultCrypto() {}

    /** Metadata read without the password. meta is flat: header fields (format 3) or vault fields, plus openCount. */
    static final class Info {
        final String kind; // "password" or "legacy-text"
        final int version;
        final JSONObject meta;

        Info(String kind, int version, JSONObject meta) {
            this.kind = kind;
            this.version = version;
            this.meta = meta;
        }
    }

    private static final int PW4_HEAD = 42; // magic 8 | memory KiB u32 | iterations u8 | parallelism u8 | salt 16 | nonce 12

    /** A format 4 vault and its metadata (which is only inside the file). */
    static final class Created {
        final byte[] vault;
        final JSONObject meta;

        Created(byte[] vault, JSONObject meta) {
            this.vault = vault;
            this.meta = meta;
        }
    }

    /** Creates a format 4 vault and returns the bytes of the .vault file. expiresAt: ISO date or null. */
    static byte[] encrypt(byte[] fileBytes, String fileName, String mimeType, String password, String level, String expiresAt, int maxOpens) throws Exception {
        return encryptWithMeta(fileBytes, fileName, mimeType, password, level, expiresAt, maxOpens).vault;
    }

    static Created encryptWithMeta(byte[] fileBytes, String fileName, String mimeType, String password, String level, String expiresAt, int maxOpens) throws Exception {
        if (fileBytes.length > MAX_FILE) throw new VaultException("tooLarge", "File too large.");
        String pw = VaultKdf.nfc(password);
        if (pw.isEmpty()) throw new VaultException("weakPassword", "Missing password.");
        String lv = normalizeLevel(level);
        VaultKdf.Argon2 argon2 = level(lv);
        String metaJson = Js.obj(
            "fileName", fileName == null || fileName.trim().isEmpty() ? "file" : fileName,
            "mimeType", mimeType == null || mimeType.trim().isEmpty() ? "application/octet-stream" : mimeType,
            "size", fileBytes.length,
            "createdAt", Js.now(),
            "expiresAt", normalizeExpiry(expiresAt),
            "maxOpens", Math.max(0, maxOpens),
            "ownerUid", null,
            "id", UUID.randomUUID().toString(),
            "securityLevel", lv);
        byte[] head = new byte[PW4_HEAD];
        System.arraycopy(Sealed.PASSWORD_MAGIC.getBytes(StandardCharsets.US_ASCII), 0, head, 0, 8);
        java.nio.ByteBuffer.wrap(head, 8, 4).putInt(argon2.memorySize);
        head[12] = (byte) argon2.iterations;
        head[13] = (byte) argon2.parallelism;
        byte[] salt = VaultKdf.random(16);
        byte[] iv = VaultKdf.random(12);
        System.arraycopy(salt, 0, head, 14, 16);
        System.arraycopy(iv, 0, head, 30, 12);
        byte[] key = VaultKdf.argon2id(pw, salt, argon2);
        byte[] plain = Sealed.seal(metaJson, fileBytes);
        try {
            byte[] ct = VaultKdf.gcm(true, key, iv, head, plain);
            return new Created(VaultKdf.concat(head, ct), new JSONObject(metaJson));
        } finally {
            VaultKdf.wipe(key, plain);
        }
    }

    private static VaultKdf.Argon2 readPw4(byte[] u) throws VaultException {
        if (u.length < PW4_HEAD + 16 + 4 || !Sealed.startsWith(u, Sealed.PASSWORD_MAGIC)) throw new VaultException("invalid", "Not a valid vault file.");
        long memory = java.nio.ByteBuffer.wrap(u, 8, 4).getInt() & 0xFFFFFFFFL;
        return Sealed.checkArgon2(memory, u[12] & 0xFF, u[13] & 0xFF);
    }

    /** Creates a format 3 vault (metadata readable without the password). Kept for tests and sample files. */
    static String encryptV3(byte[] fileBytes, String fileName, String mimeType, String password, String level, String expiresAt, int maxOpens) throws Exception {
        if (fileBytes.length > MAX_FILE) throw new VaultException("tooLarge", "File too large.");
        String pw = VaultKdf.nfc(password);
        if (pw.isEmpty()) throw new VaultException("weakPassword", "Missing password.");
        String lv = normalizeLevel(level);
        VaultKdf.Argon2 argon2 = level(lv);
        byte[] salt = VaultKdf.random(16);
        byte[] iv = VaultKdf.random(12);
        String header = Js.obj(
            "format", FORMAT_V3,
            "version", 3,
            "algorithm", "AES-256-GCM",
            "kdf", "Argon2id",
            "argon2", new Js.Raw(argon2.toJson(false)),
            "securityLevel", lv,
            "id", UUID.randomUUID().toString(),
            "fileName", fileName == null || fileName.trim().isEmpty() ? "file" : fileName,
            "mimeType", mimeType == null || mimeType.trim().isEmpty() ? "application/octet-stream" : mimeType,
            "size", fileBytes.length,
            "createdAt", Js.now(),
            "expiresAt", normalizeExpiry(expiresAt),
            "maxOpens", Math.max(0, maxOpens),
            "ownerUid", null,
            "salt", VaultKdf.b64(salt),
            "iv", VaultKdf.b64(iv));
        byte[] key = VaultKdf.argon2id(pw, salt, argon2);
        byte[] ciphertext;
        try {
            ciphertext = VaultKdf.gcm(true, key, iv, header.getBytes(StandardCharsets.UTF_8), fileBytes);
        } finally {
            VaultKdf.wipe(key);
        }
        return Js.obj("format", FORMAT_V3, "version", 3, "header", header, "openCount", 0, "ciphertext", VaultKdf.b64(ciphertext));
    }

    /** Creates a format 2 vault (PBKDF2 250,000) that apps released before format 3 can also open. */
    static String encryptCompatible(byte[] fileBytes, String fileName, String mimeType, String password, String expiresAt, int maxOpens) throws Exception {
        byte[] salt = VaultKdf.random(16);
        byte[] iv = VaultKdf.random(12);
        JSONObject vault = new JSONObject();
        vault.put("version", 2);
        vault.put("format", FORMAT_V2);
        vault.put("algorithm", "AES-GCM");
        vault.put("keyLength", 256);
        vault.put("requestedKeyLength", 256);
        vault.put("iterations", DEFAULT_PBKDF2_ITERATIONS);
        vault.put("securityLevel", "standard");
        vault.put("id", UUID.randomUUID().toString());
        vault.put("fileName", fileName == null || fileName.trim().isEmpty() ? "file" : fileName);
        vault.put("mimeType", mimeType == null || mimeType.trim().isEmpty() ? "application/octet-stream" : mimeType);
        vault.put("size", fileBytes.length);
        vault.put("createdAt", Js.now());
        String exp = normalizeExpiry(expiresAt);
        vault.put("expiresAt", exp == null ? JSONObject.NULL : exp);
        vault.put("maxOpens", Math.max(0, maxOpens));
        vault.put("openCount", 0);
        vault.put("ownerUid", JSONObject.NULL);
        vault.put("salt", VaultKdf.b64(salt));
        vault.put("iv", VaultKdf.b64(iv));
        byte[] key = VaultKdf.pbkdf2(password == null ? "" : password, salt, DEFAULT_PBKDF2_ITERATIONS, 256);
        try {
            vault.put("ciphertext", VaultKdf.b64(VaultKdf.gcm(true, key, iv, buildV2Aad(vault), fileBytes)));
        } finally {
            VaultKdf.wipe(key);
        }
        return writeFlat(vault);
    }

    /** Reads the metadata of any password vault, without the password. Format 4 shows only its Argon2id cost. */
    static Info inspect(String vaultText) throws VaultException {
        byte[] armored = Sealed.dearmor(vaultText);
        if (armored != null) return inspect(armored);
        return inspect(Js.parse(vaultText));
    }

    static Info inspect(byte[] bytes) throws VaultException {
        byte[] u = Sealed.vaultBytes(bytes);
        if (!Sealed.isSealed(u)) return inspect(Js.parse(new String(u, StandardCharsets.UTF_8)));
        if (!Sealed.startsWith(u, Sealed.PASSWORD_MAGIC)) throw new VaultException("unsupported", "Not a password vault.");
        VaultKdf.Argon2 a = readPw4(u);
        try {
            JSONObject meta = new JSONObject();
            meta.put("sealed", true);
            meta.put("formatVersion", 4);
            meta.put("argon2", new JSONObject(a.toJson(false)));
            return new Info("password", 4, meta);
        } catch (Exception error) {
            throw new VaultException("invalid", "Not a valid vault file.");
        }
    }

    /**
     * Opens any password vault from its bytes (format 4 binary or armored, or the JSON of the older formats).
     * usedOpens = opens already counted on this device for this file; usedOpensById = the same per vault id,
     * for format 4 where the id is known only after decryption. The file is never rewritten.
     */
    static DecryptedVault decrypt(byte[] bytes, String password, int usedOpens, Map<String, Integer> usedOpensById) throws Exception {
        byte[] u = Sealed.vaultBytes(bytes);
        if (!Sealed.isSealed(u)) return decrypt(new String(u, StandardCharsets.UTF_8), password, usedOpens);
        VaultKdf.Argon2 argon2 = readPw4(u);
        byte[] head = Arrays.copyOfRange(u, 0, PW4_HEAD);
        byte[] key = VaultKdf.argon2id(VaultKdf.nfc(password), Arrays.copyOfRange(u, 14, 30), argon2);
        byte[] plain;
        try {
            plain = VaultKdf.gcm(false, key, Arrays.copyOfRange(u, 30, 42), head, Arrays.copyOfRange(u, PW4_HEAD, u.length));
        } catch (javax.crypto.AEADBadTagException error) {
            throw new VaultException("auth", "Wrong password, or the file has been modified.");
        } finally {
            VaultKdf.wipe(key);
        }
        try {
            Sealed.Opened o = Sealed.unseal(plain);
            String id = Js.getStr(o.meta, "id");
            Integer byId = usedOpensById != null && id != null ? usedOpensById.get(id) : null;
            try {
                checkLimits(o.meta, Math.max(usedOpens, byId == null ? 0 : byId));
            } catch (VaultException limit) {
                VaultKdf.wipe(o.data);
                throw limit;
            }
            o.meta.put("openCount", 0);
            o.meta.put("formatVersion", 4);
            DecryptedVault out = new DecryptedVault(o.data, orDefault(Js.getStr(o.meta, "fileName"), "file"), orDefault(Js.getStr(o.meta, "mimeType"), "application/octet-stream"), 4);
            out.meta = o.meta;
            return out;
        } finally {
            VaultKdf.wipe(plain);
        }
    }

    private static Info inspect(JSONObject vault) throws VaultException {
        String format = Js.getStr(vault, "format");
        if (FORMAT_V3.equals(format)) {
            String headerText = Js.getStr(vault, "header");
            if (!Integer.valueOf(3).equals(Js.getInt(vault, "version")) || headerText == null || headerText.length() > MAX_HEADER) {
                throw new VaultException("unsupported", "Unsupported vault version.");
            }
            JSONObject header;
            try {
                header = Js.object(headerText);
            } catch (Exception error) {
                throw new VaultException("invalid", "Invalid vault header.");
            }
            if (!FORMAT_V3.equals(Js.getStr(header, "format")) || !Integer.valueOf(3).equals(Js.getInt(header, "version"))
                || !"Argon2id".equals(Js.getStr(header, "kdf")) || !"AES-256-GCM".equals(Js.getStr(header, "algorithm"))) {
                throw new VaultException("unsupported", "Unsupported vault version.");
            }
            try {
                header.put("openCount", Js.getInt(vault, "openCount", 0));
            } catch (Exception ignored) {
                // never thrown for a plain integer
            }
            return new Info("password", 3, header);
        }
        if (FORMAT_V2.equals(format) || LEGACY_TEXT_FORMAT.equals(format)) {
            JSONObject meta = copyWithout(vault, "ciphertext");
            if (LEGACY_TEXT_FORMAT.equals(format)) {
                try {
                    meta.put("mimeType", "text/plain");
                } catch (Exception ignored) {
                    // never thrown for a plain string
                }
                return new Info("legacy-text", 1, meta);
            }
            return new Info("password", Js.getInt(vault, "version", 1) >= 2 ? 2 : 1, meta);
        }
        throw new VaultException("unsupported", "Unsupported vault format.");
    }

    /** Stable identifier used to count opens on this device. */
    static String vaultId(JSONObject meta) {
        String id = Js.getStr(meta, "id");
        if (id != null && !id.isEmpty()) return id;
        String salt = Js.getStr(meta, "salt");
        String iv = Js.getStr(meta, "iv");
        return (salt == null ? "vault" : salt) + "-" + (iv == null ? "legacy" : iv);
    }

    static DecryptedVault decrypt(String vaultText, String password) throws Exception {
        return decrypt(vaultText, password, 0);
    }

    /** Opens any password vault. usedOpens = opens already counted on this device (the file is not rewritten). */
    static DecryptedVault decrypt(String vaultText, String password, int usedOpens) throws Exception {
        byte[] armored = Sealed.dearmor(vaultText);
        if (armored != null) return decrypt(armored, password, usedOpens, null);
        JSONObject vault = Js.parse(vaultText);
        Info info = inspect(vault);
        JSONObject meta = info.meta;
        if ("password".equals(info.kind)) checkLimits(meta, usedOpens);

        if (info.version == 3) {
            byte[] salt = VaultKdf.unb64(Js.getStr(meta, "salt"), 64);
            byte[] iv = VaultKdf.unb64(Js.getStr(meta, "iv"), 16);
            byte[] ciphertext = VaultKdf.unb64(Js.getStr(vault, "ciphertext"));
            VaultKdf.Argon2 argon2 = VaultKdf.Argon2.fromJson(meta.optJSONObject("argon2"));
            byte[] aad = Js.getStr(vault, "header").getBytes(StandardCharsets.UTF_8);
            byte[] key = VaultKdf.argon2id(VaultKdf.nfc(password), salt, argon2);
            try {
                byte[] plain = VaultKdf.gcm(false, key, iv, aad, ciphertext);
                return new DecryptedVault(plain, orDefault(Js.getStr(meta, "fileName"), "file"), orDefault(Js.getStr(meta, "mimeType"), "application/octet-stream"), 3);
            } catch (javax.crypto.AEADBadTagException error) {
                throw new VaultException("auth", "Wrong password, or the file has been modified.");
            } finally {
                VaultKdf.wipe(key);
            }
        }

        boolean isText = "legacy-text".equals(info.kind);
        byte[] salt = VaultKdf.unb64(Js.getStr(vault, "salt"), 64);
        byte[] iv = VaultKdf.unb64(Js.getStr(vault, "iv"), 16);
        byte[] ciphertext = VaultKdf.unb64(Js.getStr(vault, "ciphertext"));
        int keyLength = 256;
        if (!isText) {
            Integer kl = Js.getInt(vault, "keyLength");
            keyLength = kl != null && (kl == 128 || kl == 192 || kl == 256) ? kl : 256;
        }
        int iterations;
        if (Js.isNull(vault, "iterations")) {
            iterations = DEFAULT_PBKDF2_ITERATIONS;
        } else {
            Integer it = Js.getInt(vault, "iterations");
            iterations = it == null ? -1 : it;
        }
        if (iterations < 1 || iterations > MAX_PBKDF2_ITERATIONS) throw new VaultException("invalid", "Invalid key derivation parameters.");
        byte[] aad = !isText && info.version >= 2 ? buildV2Aad(vault) : null;
        for (String candidate : VaultKdf.legacyCandidates(password)) {
            byte[] key = VaultKdf.pbkdf2(candidate, salt, iterations, keyLength);
            try {
                byte[] plain = VaultKdf.gcm(false, key, iv, aad, ciphertext);
                String name = Js.getStr(meta, "fileName");
                if (name == null || name.isEmpty()) name = isText ? "text-" + System.currentTimeMillis() + ".txt" : "file";
                return new DecryptedVault(plain, name, isText ? "text/plain" : orDefault(Js.getStr(meta, "mimeType"), "application/octet-stream"), info.version);
            } catch (javax.crypto.AEADBadTagException wrongForm) {
                // try the next equivalent form of the password
            } finally {
                VaultKdf.wipe(key);
            }
        }
        throw new VaultException("auth", "Wrong password, or the file has been modified.");
    }

    private static void checkLimits(JSONObject meta, int usedOpens) throws VaultException {
        String expiresAt = Js.getStr(meta, "expiresAt");
        if (expiresAt != null && !expiresAt.isEmpty()) {
            Instant expiry = parseInstant(expiresAt);
            if (expiry == null) throw new VaultException("expiry", "Invalid expiry date.");
            if (!expiry.isAfter(Instant.now())) throw new VaultException("expired", "This vault has expired.");
        }
        int maxOpens = Js.getInt(meta, "maxOpens", 0);
        int fileOpens = Js.getInt(meta, "openCount", 0);
        if (maxOpens > 0 && Math.max(usedOpens, fileOpens) >= maxOpens) {
            throw new VaultException("maxOpens", "The maximum number of opens has been reached.");
        }
    }

    /** Accepts what new Date() accepts in practice: ISO instants, offsets, plain dates. */
    static Instant parseInstant(String text) {
        try {
            return Instant.parse(text);
        } catch (Exception ignored) {
            // try the other forms
        }
        try {
            return OffsetDateTime.parse(text).toInstant();
        } catch (Exception ignored) {
            // try the other forms
        }
        try {
            return LocalDateTime.parse(text).toInstant(ZoneOffset.UTC);
        } catch (Exception ignored) {
            // try the other forms
        }
        try {
            return LocalDate.parse(text).atStartOfDay().toInstant(ZoneOffset.UTC);
        } catch (Exception ignored) {
            return null;
        }
    }

    private static String normalizeExpiry(String value) throws VaultException {
        if (value == null || value.trim().isEmpty() || "null".equals(value)) return null;
        Instant instant = parseInstant(value.trim());
        if (instant == null) throw new VaultException("expiry", "Invalid expiry date.");
        return Js.iso(instant);
    }

    private static byte[] buildV2Aad(JSONObject vault) {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (String field : V2_AAD_FIELDS) {
            if (!vault.has(field)) continue;
            if (!first) sb.append(',');
            first = false;
            sb.append(Js.str(field)).append(':').append(Js.value(vault.opt(field)));
        }
        return sb.append('}').toString().getBytes(StandardCharsets.UTF_8);
    }

    private static JSONObject copyWithout(JSONObject source, String skip) {
        JSONObject out = new JSONObject();
        Iterator<String> keys = source.keys();
        while (keys.hasNext()) {
            String k = keys.next();
            if (k.equals(skip)) continue;
            try {
                out.put(k, source.opt(k));
            } catch (Exception ignored) {
                // keys from a parsed object are always valid
            }
        }
        return out;
    }

    /** Writes the fields of a version 2 vault in their fixed order, like JSON.stringify. */
    private static String writeFlat(JSONObject vault) {
        String[] order = {"version", "format", "algorithm", "keyLength", "requestedKeyLength", "iterations", "securityLevel", "id",
            "fileName", "mimeType", "size", "createdAt", "expiresAt", "maxOpens", "openCount", "ownerUid", "salt", "iv", "ciphertext"};
        Object[] kv = new Object[order.length * 2];
        for (int i = 0; i < order.length; i++) {
            kv[2 * i] = order[i];
            kv[2 * i + 1] = vault.opt(order[i]);
        }
        return Js.obj(kv);
    }

    private static String orDefault(String value, String fallback) {
        return value == null || value.isEmpty() ? fallback : value;
    }

    /** Recognises any Vault Semplice file from its first bytes (or the whole file for JSON ones). */
    static final class Detected {
        final String kind; // password, legacy-text, post-quantum, core-lock, public-key, private-key, core-recap, unknown
        final int version;

        Detected(String kind, int version) {
            this.kind = kind;
            this.version = version;
        }
    }

    static Detected detect(byte[] raw) {
        byte[] bytes = Sealed.vaultBytes(raw);
        if (startsWith(bytes, Sealed.PASSWORD_MAGIC, 50)) return new Detected("password", 4);
        if (startsWith(bytes, Sealed.PQ_MAGIC, 12)) return new Detected("post-quantum", 4);
        if (startsWith(bytes, Sealed.CORE_MAGIC, 25)) return new Detected("core-lock", 3);
        if (startsWith(bytes, "VSVLT3PQ", 12)) return new Detected("post-quantum", 3);
        if (startsWith(bytes, "VSVLT2PQ", 12)) return new Detected("post-quantum", 2);
        if (startsWith(bytes, "VSCORELK2", 13)) return new Detected("core-lock", 2);
        if (startsWith(bytes, "VSCORELK1", 13)) return new Detected("core-lock", 1);
        try {
            JSONObject x = Js.parse(new String(bytes, StandardCharsets.UTF_8));
            String f = Js.getStr(x, "format");
            int v = Js.getInt(x, "version", 1);
            if (FORMAT_V3.equals(f)) return new Detected("password", 3);
            if (FORMAT_V2.equals(f)) return new Detected("password", v >= 2 ? 2 : 1);
            if (LEGACY_TEXT_FORMAT.equals(f)) return new Detected("legacy-text", 1);
            if ("vault-semplice-public-key".equals(f)) return new Detected("public-key", v);
            if ("vault-semplice-private-key".equals(f)) return new Detected("private-key", v);
            if ("vault-semplice-core-recap".equals(f)) return new Detected("core-recap", 2);
        } catch (Exception notJson) {
            String head = new String(bytes, 0, Math.min(600, bytes.length), StandardCharsets.UTF_8);
            if (head.contains(Sealed.RECAP_BEGIN)) return new Detected("core-recap", 3);
            if (head.contains("CORE LOCK")) return new Detected("core-recap", 1);
        }
        return new Detected("unknown", 0);
    }

    static boolean startsWith(byte[] bytes, String magic, int minLength) {
        if (bytes == null || bytes.length < minLength) return false;
        byte[] m = magic.getBytes(StandardCharsets.US_ASCII);
        for (int i = 0; i < m.length; i++) if (bytes[i] != m[i]) return false;
        return true;
    }

    static final class DecryptedVault {
        final byte[] bytes;
        final String fileName;
        final String mimeType;
        final int version;
        /** Metadata from inside a format 4 file (id, maxOpens...), null for the other formats. */
        JSONObject meta;

        DecryptedVault(byte[] bytes, String fileName, String mimeType) {
            this(bytes, fileName, mimeType, 0);
        }

        DecryptedVault(byte[] bytes, String fileName, String mimeType, int version) {
            this.bytes = bytes;
            this.fileName = fileName;
            this.mimeType = mimeType;
            this.version = version;
        }
    }
}
