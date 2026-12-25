package com.vaultsemplice.keyboard;

import org.json.JSONObject;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Core Lock, same format as the website, the CLI and the desktop apps (shared engine:
 * src/engine/vault-engine.mjs, specifications FORMAT-4.md and FORMAT-3.md).
 *
 * Creates Core Lock 3 (format 4): 50..1000 layers of AES-256-GCM or hybrid ML-KEM-1024 + X25519; the container
 * shows only its magic and a random 16-byte id, the master layer holds the sealed payload with the file metadata,
 * and the recovery document is an opaque block encrypted with a password (Argon2id + AES-256-GCM).
 * Opens Core Lock 2 (readable JSON header and document) and Core Lock 1 (plain document, ML-KEM-768 layers).
 */
final class CoreLock {
    static final byte[] MAGIC = "VSCORELK1".getBytes(StandardCharsets.US_ASCII);
    static final byte[] MAGIC2 = "VSCORELK2".getBytes(StandardCharsets.US_ASCII);
    static final byte[] MAGIC3 = Sealed.CORE_MAGIC.getBytes(StandardCharsets.US_ASCII);
    private static final byte[] HKDF_INFO_CL3 = "Vault Semplice Core Lock 3 layer".getBytes(StandardCharsets.UTF_8);
    private static final int LEAD3 = 25;        // magic 9 | container id 16 (associated data of every layer)
    private static final int RECAP3_HEAD = 58;  // magic 8 | container id 16 | memory u32 | iterations u8 | parallelism u8 | salt 16 | nonce 12
    static final int MIN_LAYERS = 50;
    static final int MAX_LAYERS = 1000;
    static final int MIN_RECAP_PASSWORD = 10;
    private static final String RECAP_FORMAT = "vault-semplice-core-recap";
    private static final String PROTECTION = "Argon2id+AES-256-GCM";
    private static final int MAX_HEADER = 64 * 1024;

    private CoreLock() {}

    interface Progress {
        void onProgress(int percent);
    }

    static final class Result {
        final byte[] container;
        final String recap;
        final int layerCount;

        Result(byte[] container, String recap, int layerCount) {
            this.container = container;
            this.recap = recap;
            this.layerCount = layerCount;
        }
    }

    static boolean isCoreLock(byte[] bytes) {
        return VaultCrypto.startsWith(bytes, "VSCORELK1", 13) || VaultCrypto.startsWith(bytes, "VSCORELK2", 13) || VaultCrypto.startsWith(bytes, Sealed.CORE_MAGIC, 13);
    }

    private static byte[] recapAad(String containerId) {
        return (RECAP_FORMAT + "|2|" + containerId).getBytes(StandardCharsets.UTF_8);
    }

    private static final String[] INTRO = {
        "ATTENZIONE (IT): questo documento contiene TUTTE le chiavi necessarie per decifrare",
        "il file .vault collegato. Conservalo in un posto DIVERSO dal file .vault. Chiunque",
        "abbia sia questo documento sia il file .vault puo' decifrare il contenuto. Non",
        "modificare, rinominare o riordinare le righe: la decifratura richiede la sequenza",
        "esatta e originale.", "",
        "WARNING (EN): this document contains ALL the keys required to decrypt the linked",
        ".vault file. Keep it in a place DIFFERENT from the .vault file. Anyone holding both",
        "this document and the .vault file can decrypt the content. Do not edit, rename or",
        "reorder the lines below: decryption needs the exact original sequence.",
    };
    private static final String[] OUTRO = {
        "--- FINE DOCUMENTO / END OF DOCUMENT ---", "",
        "Vault Semplice riconosce automaticamente il file .vault Core Lock: nella sezione",
        "\"Apri un vault\" carica il file .vault e questo documento per recuperare il",
        "contenuto originale. / Vault Semplice automatically recognizes the Core Lock",
        ".vault file: in the \"Open a vault\" section upload the .vault file and this",
        "document to recover the original content.",
    };

    /** Creates a Core Lock 3 vault; the result holds the container and the text of the protected .vsrecap document. */
    static Result encrypt(byte[] bytes, String fileName, String mimeType, String recapPassword, Progress progress) throws Exception {
        return encrypt(bytes, fileName, mimeType, recapPassword, progress, 0);
    }

    static Result encrypt(byte[] bytes, String fileName, String mimeType, String recapPassword, Progress progress, int layers) throws Exception {
        if (VaultKdf.nfc(recapPassword).length() < MIN_RECAP_PASSWORD) {
            throw new VaultException("weakPassword", "The recovery document password must be at least 10 characters.");
        }
        int layerCount = layers >= 1 && layers <= MAX_LAYERS ? layers : MIN_LAYERS + VaultKdf.RANDOM.nextInt(MAX_LAYERS - MIN_LAYERS + 1);
        String name = fileName == null || fileName.isEmpty() ? "file" : fileName;
        String mime = mimeType == null || mimeType.isEmpty() ? "application/octet-stream" : mimeType;
        byte[] containerId = VaultKdf.random(16);
        byte[] lead = VaultKdf.concat(MAGIC3, containerId);
        String created = Js.now();
        byte[] plain = Sealed.seal(Js.obj("fileName", name, "mimeType", mime, "size", bytes.length, "createdAt", created), bytes);
        List<String> lines = new ArrayList<>();
        byte[] current;
        try {
            current = aesLayer(plain, 0, lead, lines);
        } finally {
            VaultKdf.wipe(plain);
        }
        int every = Math.max(1, layerCount / 100);
        for (int i = 1; i <= layerCount; i++) {
            if (VaultKdf.RANDOM.nextBoolean()) {
                PqCrypto.KeyPair pair = PqCrypto.generateKeyPair(PqCrypto.HYBRID);
                try {
                    current = PqCrypto.hybridSeal(current, pair.publicKey, pair.x25519PublicKey, lead, HKDF_INFO_CL3, false);
                    lines.add("LAYER " + i + " | " + PqCrypto.HYBRID + " | secretKey=" + VaultKdf.b64(pair.secretKey)
                        + " | x25519SecretKey=" + VaultKdf.b64(pair.x25519SecretKey) + " | keyId=" + pair.keyId);
                } finally {
                    pair.wipe();
                }
            } else {
                current = aesLayer(current, i, lead, lines);
            }
            if (progress != null && (i % every == 0 || i == layerCount)) progress.onProgress((int) Math.round(i * 100.0 / layerCount));
        }
        byte[] container = VaultKdf.concat(lead, current);
        String idHex = Sealed.hex(containerId, 0, 16);

        StringBuilder text = new StringBuilder();
        text.append("=== VAULT SEMPLICE — CORE LOCK 3 — DOCUMENTO DI RECUPERO / RECOVERY DOCUMENT ===\n\n");
        text.append("File originale / Original file: ").append(oneLine(name)).append('\n');
        text.append("Creato il / Created at: ").append(created).append('\n');
        text.append("Contenitore / Container: ").append(idHex).append('\n');
        text.append("Numero di strati / Layer count: ").append(layerCount).append(" (+1 strato master / +1 master layer)\n\n");
        for (String l : INTRO) text.append(l).append('\n');
        text.append("\n--- SEQUENZA STRATI / LAYER SEQUENCE ---\n");
        for (String l : lines) text.append(l).append('\n');
        for (int i = 0; i < OUTRO.length; i++) text.append(OUTRO[i]).append(i + 1 < OUTRO.length ? "\n" : "");
        lines.clear();

        byte[] recapPlain = text.toString().getBytes(StandardCharsets.UTF_8);
        byte[] head = new byte[RECAP3_HEAD];
        System.arraycopy(Sealed.RECAP_MAGIC.getBytes(StandardCharsets.US_ASCII), 0, head, 0, 8);
        System.arraycopy(containerId, 0, head, 8, 16);
        ByteBuffer.wrap(head, 24, 4).putInt(VaultKdf.KEY_FILE.memorySize);
        head[28] = (byte) VaultKdf.KEY_FILE.iterations;
        head[29] = (byte) VaultKdf.KEY_FILE.parallelism;
        byte[] salt = VaultKdf.random(16);
        byte[] nonce = VaultKdf.random(12);
        System.arraycopy(salt, 0, head, 30, 16);
        System.arraycopy(nonce, 0, head, 46, 12);
        byte[] key = VaultKdf.argon2id(VaultKdf.nfc(recapPassword), salt, VaultKdf.KEY_FILE);
        try {
            byte[] ct = VaultKdf.gcm(true, key, nonce, head, recapPlain);
            String b64 = VaultKdf.b64(VaultKdf.concat(head, ct));
            StringBuilder body = new StringBuilder();
            for (int i = 0; i < b64.length(); i += 64) {
                if (i > 0) body.append('\n');
                body.append(b64, i, Math.min(b64.length(), i + 64));
            }
            String recap = "Vault Semplice - Core Lock\n"
                + "Documento di recupero: conservalo in un posto diverso dal file .vault. Serve anche la sua password.\n"
                + "Recovery document: keep it apart from the .vault file. Its password is needed too.\n"
                + "\n"
                + Sealed.RECAP_BEGIN + "\n" + body + "\n" + Sealed.RECAP_END + "\n";
            return new Result(container, recap, layerCount);
        } finally {
            VaultKdf.wipe(key, recapPlain);
        }
    }

    /** Creates a Core Lock 2 vault (readable header). Kept for tests and sample files. */
    static Result encryptV2(byte[] bytes, String fileName, String mimeType, String recapPassword, Progress progress, int layers) throws Exception {
        if (VaultKdf.nfc(recapPassword).length() < MIN_RECAP_PASSWORD) {
            throw new VaultException("weakPassword", "The recovery document password must be at least 10 characters.");
        }
        int layerCount = layers >= 1 && layers <= MAX_LAYERS ? layers : MIN_LAYERS + VaultKdf.RANDOM.nextInt(MAX_LAYERS - MIN_LAYERS + 1);
        String name = fileName == null || fileName.isEmpty() ? "file" : fileName;
        String mime = mimeType == null || mimeType.isEmpty() ? "application/octet-stream" : mimeType;
        String containerId = UUID.randomUUID().toString();
        String created = Js.now();
        String header = Js.obj("mode", "core-lock", "version", 2, "containerId", containerId, "fileName", name, "mimeType", mime,
            "originalSize", bytes.length, "layerCount", layerCount, "createdAt", created,
            "layerAuthentication", "AES-GCM-AAD", "recapProtection", PROTECTION);
        byte[] hb = header.getBytes(StandardCharsets.UTF_8);

        List<String> lines = new ArrayList<>();
        byte[] current = aesLayer(bytes, 0, hb, lines);
        int every = Math.max(1, layerCount / 100);
        for (int i = 1; i <= layerCount; i++) {
            if (VaultKdf.RANDOM.nextBoolean()) {
                PqCrypto.KeyPair pair = PqCrypto.generateKeyPair(PqCrypto.HYBRID);
                try {
                    current = PqCrypto.encrypt(current, "", "application/octet-stream", pair.publicPart(), true);
                    lines.add("LAYER " + i + " | " + PqCrypto.HYBRID + " | secretKey=" + VaultKdf.b64(pair.secretKey)
                        + " | x25519SecretKey=" + VaultKdf.b64(pair.x25519SecretKey) + " | keyId=" + pair.keyId);
                } finally {
                    pair.wipe();
                }
            } else {
                current = aesLayer(current, i, hb, lines);
            }
            if (progress != null && (i % every == 0 || i == layerCount)) progress.onProgress((int) Math.round(i * 100.0 / layerCount));
        }
        ByteBuffer out = ByteBuffer.allocate(13 + hb.length + current.length);
        out.put(MAGIC2);
        out.putInt(hb.length);
        out.put(hb);
        out.put(current);

        StringBuilder text = new StringBuilder();
        text.append("=== VAULT SEMPLICE — CORE LOCK 2 — DOCUMENTO DI RECUPERO / RECOVERY DOCUMENT ===\n\n");
        text.append("File originale / Original file: ").append(oneLine(name)).append('\n');
        text.append("Creato il / Created at: ").append(created).append('\n');
        text.append("Contenitore / Container: ").append(containerId).append('\n');
        text.append("Numero di strati / Layer count: ").append(layerCount).append(" (+1 strato master / +1 master layer)\n\n");
        for (String l : INTRO) text.append(l).append('\n');
        text.append("\n--- SEQUENZA STRATI / LAYER SEQUENCE ---\n");
        for (String l : lines) text.append(l).append('\n');
        for (int i = 0; i < OUTRO.length; i++) text.append(OUTRO[i]).append(i + 1 < OUTRO.length ? "\n" : "");
        lines.clear();

        byte[] plain = text.toString().getBytes(StandardCharsets.UTF_8);
        byte[] salt = VaultKdf.random(16);
        byte[] nonce = VaultKdf.random(12);
        byte[] key = VaultKdf.argon2id(VaultKdf.nfc(recapPassword), salt, VaultKdf.KEY_FILE);
        try {
            byte[] ct = VaultKdf.gcm(true, key, nonce, recapAad(containerId), plain);
            String recap = Js.pretty("format", RECAP_FORMAT, "version", 2, "containerId", containerId, "fileName", name,
                "layerCount", layerCount, "createdAt", created, "protection", PROTECTION, "argon2", new Js.Raw(VaultKdf.KEY_FILE.toJson(true)),
                "salt", VaultKdf.b64(salt), "nonce", VaultKdf.b64(nonce), "ciphertext", VaultKdf.b64(ct));
            return new Result(out.array(), recap, layerCount);
        } finally {
            VaultKdf.wipe(key, plain);
        }
    }

    /** The name on one line: a line break inside it would add a line to the recovery document. */
    private static String oneLine(String name) {
        return name.replaceAll("[\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029]+", " ");
    }

    private static byte[] aesLayer(byte[] data, int index, byte[] aad, List<String> lines) throws Exception {
        byte[] key = VaultKdf.random(32);
        byte[] iv = VaultKdf.random(12);
        try {
            byte[] out = VaultKdf.gcm(true, key, iv, aad, data);
            lines.add("LAYER " + index + (index == 0 ? " (MASTER)" : "") + " | AES-256-GCM | key=" + VaultKdf.b64(key) + " | iv=" + VaultKdf.b64(iv));
            return out;
        } finally {
            VaultKdf.wipe(key);
        }
    }

    private static final class Parsed {
        int version;
        JSONObject header;
        byte[] headerBytes;
        int bodyOffset;
    }

    private static Parsed parse(byte[] b) throws VaultException {
        try {
            int version = VaultCrypto.startsWith(b, "VSCORELK2", 13) ? 2 : VaultCrypto.startsWith(b, "VSCORELK1", 13) ? 1 : 0;
            if (version == 0) throw new IllegalArgumentException();
            long hl = ByteBuffer.wrap(b, 9, 4).getInt() & 0xFFFFFFFFL;
            if (hl <= 0 || hl > MAX_HEADER || 13 + hl > b.length) throw new IllegalArgumentException();
            byte[] hb = Arrays.copyOfRange(b, 13, 13 + (int) hl);
            JSONObject h = Js.object(new String(hb, StandardCharsets.UTF_8));
            int layers = Js.getInt(h, "layerCount", 0);
            if (!"core-lock".equals(Js.getStr(h, "mode")) || !Integer.valueOf(version).equals(Js.getInt(h, "version")) || layers < 1 || layers > MAX_LAYERS) {
                throw new IllegalArgumentException();
            }
            Parsed p = new Parsed();
            p.version = version;
            p.header = h;
            p.headerBytes = hb;
            p.bodyOffset = 13 + (int) hl;
            return p;
        } catch (Exception error) {
            throw new VaultException("invalid", "Invalid Core Lock vault.");
        }
    }

    /** Header of a Core Lock vault (fileName, layerCount...), plus "containerVersion". */
    static JSONObject header(byte[] container) throws Exception {
        if (VaultCrypto.startsWith(container, Sealed.CORE_MAGIC, LEAD3 + 16)) {
            JSONObject h = new JSONObject();
            h.put("mode", "core-lock");
            h.put("version", 3);
            h.put("containerVersion", 3);
            h.put("sealed", true);
            h.put("containerId", Sealed.hex(container, 9, 16));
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

    /** True when the recovery document is a protected (Core Lock 2) one that needs its password. */
    static boolean recapNeedsPassword(String recapText) {
        if (readRecap3(recapText) != null) return true;
        try {
            return RECAP_FORMAT.equals(Js.getStr(Js.object(Js.extractJsonObject(recapText)), "format"));
        } catch (Exception error) {
            return false;
        }
    }

    private static VaultException unlockFailed() {
        return new VaultException("unlock", "Unable to unlock key or file.");
    }

    private static String unlockRecap(String recapText, String password, String containerId) throws Exception {
        JSONObject x;
        try {
            x = Js.object(Js.extractJsonObject(recapText));
        } catch (Exception error) {
            throw unlockFailed();
        }
        if (!RECAP_FORMAT.equals(Js.getStr(x, "format")) || !Integer.valueOf(2).equals(Js.getInt(x, "version")) || !PROTECTION.equals(Js.getStr(x, "protection"))) {
            throw unlockFailed();
        }
        if (!containerId.equals(Js.getStr(x, "containerId"))) {
            throw new VaultException("recapMismatch", "This recovery document belongs to another Core Lock vault.");
        }
        VaultKdf.Argon2 p = VaultKdf.Argon2.fromJson(x.optJSONObject("argon2"));
        byte[] salt = VaultKdf.unb64(Js.getStr(x, "salt"), 64);
        byte[] nonce = VaultKdf.unb64(Js.getStr(x, "nonce"), 16);
        byte[] ct = VaultKdf.unb64(Js.getStr(x, "ciphertext"));
        for (String candidate : VaultKdf.tolerantCandidates(password)) {
            byte[] key = VaultKdf.argon2id(candidate, salt, p);
            try {
                byte[] plain = VaultKdf.gcm(false, key, nonce, recapAad(containerId), ct);
                try {
                    return new String(plain, StandardCharsets.UTF_8);
                } finally {
                    VaultKdf.wipe(plain);
                }
            } catch (javax.crypto.AEADBadTagException wrongForm) {
                // next form of the password
            } finally {
                VaultKdf.wipe(key);
            }
        }
        throw new VaultException("recapPassword", "Wrong recovery document password.");
    }

    /** The binary block of a Core Lock 3 recovery document, or null when the text is not one. */
    private static byte[] readRecap3(String text) {
        String s = text == null ? "" : text;
        int a = s.indexOf(Sealed.RECAP_BEGIN);
        if (a < 0) return null;
        int z = s.indexOf(Sealed.RECAP_END, a + 1);
        if (z < 0) return null;
        byte[] u;
        try {
            u = VaultKdf.unb64(s.substring(a + Sealed.RECAP_BEGIN.length(), z), 4 * 1024 * 1024);
        } catch (Exception error) {
            return null;
        }
        if (u.length < RECAP3_HEAD + 16 || !Sealed.startsWith(u, Sealed.RECAP_MAGIC)) return null;
        return u;
    }

    private static String unlockRecap3(String recapText, String password, byte[] containerId) throws Exception {
        byte[] u = readRecap3(recapText);
        if (u == null || !Arrays.equals(Arrays.copyOfRange(u, 8, 24), containerId)) {
            throw new VaultException("recapMismatch", "This recovery document belongs to another Core Lock vault.");
        }
        long memory = ByteBuffer.wrap(u, 24, 4).getInt() & 0xFFFFFFFFL;
        VaultKdf.Argon2 p = Sealed.checkArgon2(memory, u[28] & 0xFF, u[29] & 0xFF);
        byte[] head = Arrays.copyOfRange(u, 0, RECAP3_HEAD);
        byte[] salt = Arrays.copyOfRange(u, 30, 46);
        byte[] nonce = Arrays.copyOfRange(u, 46, 58);
        byte[] ct = Arrays.copyOfRange(u, RECAP3_HEAD, u.length);
        for (String candidate : VaultKdf.tolerantCandidates(password)) {
            byte[] key = VaultKdf.argon2id(candidate, salt, p);
            try {
                byte[] plain = VaultKdf.gcm(false, key, nonce, head, ct);
                try {
                    return new String(plain, StandardCharsets.UTF_8);
                } finally {
                    VaultKdf.wipe(plain);
                }
            } catch (javax.crypto.AEADBadTagException wrongForm) {
                // next form of the password
            } finally {
                VaultKdf.wipe(key);
            }
        }
        throw new VaultException("recapPassword", "Wrong recovery document password.");
    }

    private static VaultCrypto.DecryptedVault decrypt3(byte[] container, String recapText, String recapPassword, Progress progress) throws Exception {
        if (container.length < LEAD3 + 16) throw new VaultException("invalid", "Invalid Core Lock vault.");
        byte[] lead = Arrays.copyOfRange(container, 0, LEAD3);
        String text = unlockRecap3(recapText, recapPassword, Arrays.copyOfRange(container, 9, LEAD3));
        try {
            Map<Integer, Map<String, String>> layers = parseRecap(text);
            if (layers.containsKey(-1)) throw new IllegalStateException();
            int layerCount = layers.size() - 1;
            if (layerCount < 1 || layerCount > MAX_LAYERS) throw new IllegalStateException();
            byte[] current = Arrays.copyOfRange(container, LEAD3, container.length);
            int every = Math.max(1, layerCount / 100);
            for (int i = layerCount; i >= 1; i--) {
                Map<String, String> layer = layers.get(i);
                if (layer == null) throw new IllegalStateException();
                String algo = layer.get("algo");
                if (PqCrypto.HYBRID.equals(algo)) {
                    PqCrypto.KeyPair key = new PqCrypto.KeyPair(PqCrypto.HYBRID, new byte[0], VaultKdf.unb64(layer.get("secretKey"), 8192),
                        null, VaultKdf.unb64(layer.get("x25519SecretKey"), 64), "");
                    try {
                        current = PqCrypto.hybridOpen(current, 0, lead, key, HKDF_INFO_CL3);
                    } finally {
                        key.wipe();
                    }
                } else if ("AES-256-GCM".equals(algo)) {
                    current = aesUnlayer(current, layer, lead);
                } else {
                    throw new IllegalStateException();
                }
                if (progress != null && (i % every == 0 || i == 1)) progress.onProgress((int) Math.round((layerCount - i + 1) * 100.0 / layerCount));
            }
            Map<String, String> master = layers.get(0);
            if (master == null || !"AES-256-GCM".equals(master.get("algo"))) throw new IllegalStateException();
            byte[] plain = aesUnlayer(current, master, lead);
            try {
                Sealed.Opened o = Sealed.unseal(plain);
                o.meta.put("layerCount", layerCount);
                o.meta.put("containerVersion", 3);
                String name = Js.getStr(o.meta, "fileName");
                String mime = Js.getStr(o.meta, "mimeType");
                VaultCrypto.DecryptedVault out = new VaultCrypto.DecryptedVault(o.data, name == null || name.isEmpty() ? "file" : name, mime == null || mime.isEmpty() ? "application/octet-stream" : mime, 3);
                out.meta = o.meta;
                return out;
            } finally {
                VaultKdf.wipe(plain);
            }
        } catch (VaultException error) {
            if (!"unlock".equals(error.code) && !"keyMismatch".equals(error.code) && !"invalid".equals(error.code)) throw error;
            throw unlockFailed();
        } catch (Exception error) {
            throw unlockFailed();
        }
    }

    /** Opens Core Lock 3 and 2 (protected document + its password) or Core Lock 1 (plain document). */
    static VaultCrypto.DecryptedVault decrypt(byte[] container, String recapText, String recapPassword, Progress progress) throws Exception {
        if (VaultCrypto.startsWith(container, Sealed.CORE_MAGIC, 9)) return decrypt3(container, recapText, recapPassword, progress);
        Parsed parsed = parse(container);
        String text = recapText == null ? "" : recapText;
        if (parsed.version == 2 && readRecap3(text) != null) {
            throw new VaultException("recapMismatch", "This recovery document belongs to another Core Lock vault.");
        }
        if (parsed.version == 2) {
            String id = Js.getStr(parsed.header, "containerId");
            text = unlockRecap(text, recapPassword, id == null ? "" : id);
        } else if (recapNeedsPassword(text)) {
            throw new VaultException("recapMismatch", "This recovery document belongs to another Core Lock vault.");
        }
        try {
            int layerCount = Js.getInt(parsed.header, "layerCount", 0);
            Map<Integer, Map<String, String>> layers = parseRecap(text);
            if (layers.size() != layerCount + 1) throw new IllegalStateException();
            byte[] aad = parsed.version == 2 ? parsed.headerBytes : null;
            byte[] current = Arrays.copyOfRange(container, parsed.bodyOffset, container.length);
            int every = Math.max(1, layerCount / 100);
            for (int i = layerCount; i >= 1; i--) {
                Map<String, String> layer = layers.get(i);
                if (layer == null) throw new IllegalStateException();
                String algo = layer.get("algo");
                if (PqCrypto.HYBRID.equals(algo) && parsed.version == 2) {
                    PqCrypto.KeyPair key = new PqCrypto.KeyPair(PqCrypto.HYBRID, new byte[0], VaultKdf.unb64(layer.get("secretKey"), 8192),
                        null, VaultKdf.unb64(layer.get("x25519SecretKey"), 64), layer.get("keyId"));
                    try {
                        current = PqCrypto.decrypt(current, key).bytes;
                    } finally {
                        key.wipe();
                    }
                } else if (PqCrypto.MLKEM768.equals(algo)) {
                    PqCrypto.KeyPair key = new PqCrypto.KeyPair(PqCrypto.MLKEM768, new byte[0], VaultKdf.unb64(layer.get("secretKey"), 8192), null, null, layer.get("keyId"));
                    try {
                        current = PqCrypto.decrypt(current, key).bytes;
                    } finally {
                        key.wipe();
                    }
                } else if ("AES-256-GCM".equals(algo)) {
                    current = aesUnlayer(current, layer, aad);
                } else {
                    throw new IllegalStateException();
                }
                if (progress != null && (i % every == 0 || i == 1)) progress.onProgress((int) Math.round((layerCount - i + 1) * 100.0 / layerCount));
            }
            Map<String, String> master = layers.get(0);
            if (master == null || !"AES-256-GCM".equals(master.get("algo"))) throw new IllegalStateException();
            current = aesUnlayer(current, master, aad);
            Long size = Js.getLong(parsed.header, "originalSize");
            if (size == null || current.length != size) throw new IllegalStateException();
            String name = Js.getStr(parsed.header, "fileName");
            String mime = Js.getStr(parsed.header, "mimeType");
            return new VaultCrypto.DecryptedVault(current, name == null || name.isEmpty() ? "file" : name, mime == null || mime.isEmpty() ? "application/octet-stream" : mime, parsed.version);
        } catch (VaultException error) {
            if (!"unlock".equals(error.code)) throw error;
            throw unlockFailed();
        } catch (Exception error) {
            throw unlockFailed();
        }
    }

    private static byte[] aesUnlayer(byte[] data, Map<String, String> layer, byte[] aad) throws Exception {
        byte[] key = VaultKdf.unb64(layer.get("key"), 64);
        try {
            return VaultKdf.gcm(false, key, VaultKdf.unb64(layer.get("iv"), 16), aad, data);
        } finally {
            VaultKdf.wipe(key);
        }
    }

    private static final Pattern LAYER = Pattern.compile("^LAYER\\s+(\\d+)");

    /** Parses the "LAYER n | ALGO | field=value | ..." lines of a recovery document. */
    private static Map<Integer, Map<String, String>> parseRecap(String text) {
        Map<Integer, Map<String, String>> layers = new HashMap<>();
        int count = 0;
        for (String raw : text.split("\\r?\\n")) {
            String line = raw.trim();
            if (!line.startsWith("LAYER")) continue;
            int bar = line.indexOf('|');
            if (bar == -1) continue;
            Matcher match = LAYER.matcher(line.substring(0, bar).trim());
            if (!match.find()) continue;
            int index = Integer.parseInt(match.group(1));
            String[] parts = line.substring(bar + 1).split("\\|");
            Map<String, String> fields = new HashMap<>();
            fields.put("algo", parts[0].trim());
            for (int i = 1; i < parts.length; i++) {
                String part = parts[i].trim();
                int eq = part.indexOf('=');
                if (eq <= 0) continue;
                fields.put(part.substring(0, eq).trim(), part.substring(eq + 1).trim());
            }
            layers.put(index, fields);
            count++;
        }
        // A repeated index means the document was edited: the sizes no longer match and opening fails.
        if (count != layers.size()) layers.put(-1, new HashMap<>());
        return layers;
    }
}
