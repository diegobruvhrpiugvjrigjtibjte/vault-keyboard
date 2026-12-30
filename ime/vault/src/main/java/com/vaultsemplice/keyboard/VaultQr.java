package com.vaultsemplice.keyboard;

import com.google.zxing.WriterException;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;
import com.google.zxing.qrcode.encoder.ByteMatrix;
import com.google.zxing.qrcode.encoder.Encoder;

import java.net.IDN;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Vault QR (VQR1): a QR code whose content (link, text, Wi-Fi network) opens only with a password.
 * Same format as the website, the CLI and the desktop apps (src/engine/vault-qr.mjs, VAULT-QR.md):
 * version | memLog2 | passes | salt 16 | nonce 12 | AES-256-GCM(content padded with zeros) + tag 16,
 * key = Argon2id(password NFC, 2^memLog2 KiB, passes, parallelism 1), AAD = the first 31 bytes.
 * Error codes: not_vault_qr, damaged, unsupported, wrong_password, short_password, empty, too_long, bad_content.
 */
final class VaultQr {
    static final String PREFIX = "VQR1.";
    static final String OPEN_URL = "https://vaultsemplice.com/qr#";
    static final int VERSION = 1;
    static final int MEM_LOG2 = 16; // 64 MiB
    static final int PASSES = 3;
    /** QR Art Studio makes codes of up to 2000 bytes: every app must open them. */
    static final int MAX_READ_BYTES = 2000;
    static final int MAX_BYTES = 500;
    static final int MIN_PASSWORD = 10;
    private static final int HEADER = 3, SALT = 16, NONCE = 12, TAG = 16;
    /** The longest valid code: anything bigger is refused before the slow key derivation. */
    static final int MAX_CODE_BYTES = HEADER + SALT + NONCE + TAG + (MAX_READ_BYTES + 1 + 15) / 16 * 16;
    private static final int MAX_INPUT = 64 * 1024;
    private static final Pattern B64URL = Pattern.compile("^[A-Za-z0-9_-]+$");

    private VaultQr() {}

    private static VaultException fail(String code) {
        return new VaultException(code, code);
    }

    private static byte[] key(String password, byte[] salt, int memLog2, int passes) {
        return VaultKdf.argon2id(VaultKdf.nfc(password), salt, new VaultKdf.Argon2(1 << memLog2, passes, 1));
    }

    /** Encrypts the content and returns the code "VQR1.<data>". */
    static String seal(String content, String password) throws VaultException {
        if (password == null || VaultKdf.nfc(password).length() < MIN_PASSWORD) throw fail("short_password");
        byte[] body = (content == null ? "" : content).getBytes(StandardCharsets.UTF_8);
        if (body.length == 0) throw fail("empty");
        if (body.length > MAX_BYTES) throw fail("too_long");
        for (byte b : body) if (b == 0) throw fail("bad_content");
        // zero padding to a multiple of 16, at least one zero byte: the code does not reveal the exact length
        byte[] padded = Arrays.copyOf(body, ((body.length + 1 + 15) / 16) * 16);
        byte[] salt = new byte[SALT], nonce = new byte[NONCE];
        VaultKdf.RANDOM.nextBytes(salt);
        VaultKdf.RANDOM.nextBytes(nonce);
        byte[] aad = new byte[HEADER + SALT + NONCE];
        aad[0] = VERSION; aad[1] = MEM_LOG2; aad[2] = PASSES;
        System.arraycopy(salt, 0, aad, HEADER, SALT);
        System.arraycopy(nonce, 0, aad, HEADER + SALT, NONCE);
        byte[] k = key(password, salt, MEM_LOG2, PASSES);
        try {
            byte[] sealed = VaultKdf.gcm(true, k, nonce, aad, padded);
            byte[] all = new byte[aad.length + sealed.length];
            System.arraycopy(aad, 0, all, 0, aad.length);
            System.arraycopy(sealed, 0, all, aad.length, sealed.length);
            return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(all);
        } catch (Exception e) {
            throw new VaultException("damaged", e.getMessage());
        } finally {
            Arrays.fill(k, (byte) 0);
            Arrays.fill(padded, (byte) 0);
            Arrays.fill(body, (byte) 0);
        }
    }

    /** Finds the code in a link, "#VQR1...", "?c=VQR1...", a .vaultqr file or the bare code. */
    static byte[] parse(String input) throws VaultException {
        if (input != null && input.length() > MAX_INPUT) throw fail("damaged");
        String text = input == null ? "" : input.trim();
        int at = text.indexOf(PREFIX);
        if (at == -1) throw fail("not_vault_qr");
        String data = text.substring(at + PREFIX.length()).split("[\\s&?#]", 2)[0];
        if (data.isEmpty() || !B64URL.matcher(data).matches()) throw fail("not_vault_qr");
        byte[] bytes;
        try {
            bytes = Base64.getUrlDecoder().decode(data);
        } catch (IllegalArgumentException e) {
            throw fail("damaged");
        }
        if (bytes.length < HEADER + SALT + NONCE + TAG + 16 || bytes.length > MAX_CODE_BYTES
            || (bytes.length - HEADER - SALT - NONCE - TAG) % 16 != 0
            || !Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(data)) throw fail("damaged");
        if (bytes[0] != VERSION) throw fail("unsupported");
        // refuse parameters a forged code could use to freeze the phone or weaken the key
        if (bytes[1] < 15 || bytes[1] > 18 || bytes[2] < 2 || bytes[2] > 10) throw fail("unsupported");
        return bytes;
    }

    /** Decrypts a code or a link. */
    static String open(String input, String password) throws VaultException {
        byte[] bytes = parse(input);
        int aadLen = HEADER + SALT + NONCE;
        byte[] aad = Arrays.copyOfRange(bytes, 0, aadLen);
        byte[] salt = Arrays.copyOfRange(bytes, HEADER, HEADER + SALT);
        byte[] nonce = Arrays.copyOfRange(bytes, HEADER + SALT, aadLen);
        byte[] k = key(password == null ? "" : password, salt, bytes[1], bytes[2]);
        byte[] plain;
        try {
            plain = VaultKdf.gcm(false, k, nonce, aad, Arrays.copyOfRange(bytes, aadLen, bytes.length));
        } catch (Exception e) {
            throw fail("wrong_password");
        } finally {
            Arrays.fill(k, (byte) 0);
        }
        int end = plain.length;
        while (end > 0 && plain[end - 1] == 0) end--;
        try {
            // canonical padding only: between 1 and 16 zero bytes, none inside the text
            boolean canonical = end > 0 && end <= MAX_READ_BYTES && plain.length == (end + 1 + 15) / 16 * 16;
            for (int i = 0; canonical && i < end; i++) canonical = plain[i] != 0;
            if (!canonical) throw fail("damaged");
            return StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(plain, 0, end)).toString();
        } catch (CharacterCodingException e) {
            throw fail("damaged");
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    static String link(String code) {
        return OPEN_URL + code;
    }

    /** What the decrypted content is, so every app shows it the same safe way. */
    static final class Content {
        final String kind; // link | wifi | text
        final String text;
        String url = "", host = "", ssid = "", password = "", security = "";
        boolean secure;

        Content(String kind, String text) {
            this.kind = kind;
            this.text = text;
        }
    }

    private static final Pattern URL = Pattern.compile("^(https?)://([^/?#]*)(.*)$", Pattern.CASE_INSENSITIVE);

    // written out: Android does not know the (?U) flag of the desktop Java
    private static final Pattern SPACE = Pattern.compile("[\\s\\x0B\\x85\\p{Z}]");

    static Content classify(String text) {
        Matcher m = URL.matcher(text);
        if (m.matches() && !SPACE.matcher(text).find()) {
            String scheme = m.group(1).toLowerCase(Locale.ROOT);
            String authority = m.group(2), rest = m.group(3);
            String userInfo = "";
            int atSign = authority.lastIndexOf('@');
            if (atSign >= 0) { userInfo = authority.substring(0, atSign + 1); authority = authority.substring(atSign + 1); }
            String hostPart = authority, port = "";
            if (authority.startsWith("[")) {
                int close = authority.indexOf(']');
                if (close > 0) { hostPart = authority.substring(0, close + 1); port = authority.substring(close + 1); }
            } else {
                int colon = authority.lastIndexOf(':');
                if (colon >= 0) { hostPart = authority.substring(0, colon); port = authority.substring(colon); }
            }
            String host = null;
            if (!hostPart.isEmpty() && (port.isEmpty() || port.matches(":\\d{0,5}"))) {
                try {
                    // the host as the browser will show it: Unicode names become xn--, so look-alike letters are visible
                    host = hostPart.startsWith("[") ? hostPart.toLowerCase(Locale.ROOT) : IDN.toASCII(hostPart, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
                } catch (IllegalArgumentException e) {
                    host = null;
                }
            }
            if (host != null && !host.isEmpty() && userInfo.isEmpty()) {
                Content c = new Content("link", text);
                if (rest.isEmpty() || rest.charAt(0) != '/') rest = "/" + rest;
                c.url = scheme + "://" + host + port + rest;
                c.host = host.startsWith("[") ? host.substring(1, host.length() - 1) : host;
                c.secure = "https".equals(scheme);
                return c;
            }
        }
        if (text.regionMatches(true, 0, "WIFI:", 0, 5)) {
            Map<String, String> f = parseWifi(text.substring(5));
            Content c = new Content("wifi", text);
            c.ssid = valueOr(f, "S");
            c.password = valueOr(f, "P");
            c.security = valueOr(f, "T");
            return c;
        }
        return new Content("text", text);
    }

    private static String valueOr(Map<String, String> f, String key) {
        String v = f.get(key);
        return v == null ? "" : v;
    }

    private static Map<String, String> parseWifi(String body) {
        Map<String, String> fields = new HashMap<>();
        StringBuilder key = new StringBuilder(), val = new StringBuilder();
        boolean inKey = true;
        for (int i = 0; i < body.length(); i++) {
            char ch = body.charAt(i);
            if (ch == '\\' && i + 1 < body.length()) { (inKey ? key : val).append(body.charAt(++i)); continue; }
            if (inKey && ch == ':') { inKey = false; continue; }
            if (!inKey && ch == ';') {
                fields.put(key.toString().toUpperCase(Locale.ROOT), val.toString());
                key.setLength(0); val.setLength(0); inKey = true;
                continue;
            }
            (inKey ? key : val).append(ch);
        }
        if (!inKey && key.length() > 0) fields.put(key.toString().toUpperCase(Locale.ROOT), val.toString());
        return fields;
    }

    /** The WIFI: text phone cameras understand. */
    static String wifiText(String ssid, String password, String security) {
        return "WIFI:S:" + escWifi(ssid) + ";T:" + security + ";P:" + escWifi(password) + ";;";
    }

    private static String escWifi(String s) {
        return (s == null ? "" : s).replaceAll("([\\\\;,:\"])", "\\\\$1");
    }

    /** QR matrix of the text (error correction M, smallest version), without the quiet zone. */
    static boolean[][] matrix(String text) {
        try {
            // the link is plain ASCII: byte mode without an ECI header, as the other apps write it
            ByteMatrix m = Encoder.encode(text, ErrorCorrectionLevel.M).getMatrix();
            boolean[][] out = new boolean[m.getHeight()][m.getWidth()];
            for (int y = 0; y < m.getHeight(); y++) for (int x = 0; x < m.getWidth(); x++) out[y][x] = m.get(x, y) == 1;
            return out;
        } catch (WriterException e) {
            throw new IllegalStateException(e);
        }
    }
}
