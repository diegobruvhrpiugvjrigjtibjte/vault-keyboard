package com.vaultsemplice.keyboard;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** What the panel does on top of the shared engine: finding vaults in messages, passwords, photo data. No Android classes. */
final class Vaults {
    static final int MAX_FILE = 64 * 1024 * 1024;
    static final int MIN_TEXT_PASSWORD = 8;

    private static final Pattern ARMOR = Pattern.compile("(?:VlNWTFQ0|VlNDT1JFTEsz)[A-Za-z0-9+/=\\s]*");
    private static final Pattern QR = Pattern.compile("VQR1\\.[A-Za-z0-9_-]+");

    private Vaults() {}

    /** The vault, the Vault QR code or the key found in a text, cleaned of whatever is around it. Null when there is none. */
    static String find(CharSequence source) {
        if (source == null || source.length() < 20 || source.length() > 90 * 1024 * 1024) return null;
        String text = source.toString().trim();
        if (Sealed.dearmor(text) != null) return text;
        Matcher m = ARMOR.matcher(text);
        while (m.find()) {
            String block = m.group();
            if (Sealed.dearmor(block) != null) return block.trim();
            // words written after the vault look like base64 too: drop the last lines or words one at a time
            for (int cut = lastGap(block), n = 0; cut > 0 && n < 60; cut = lastGap(block), n++) {
                block = block.substring(0, cut);
                if (Sealed.dearmor(block) != null) return block.trim();
            }
        }
        m = QR.matcher(text);
        if (m.find()) return m.group();
        int a = text.indexOf('{'), b = text.lastIndexOf('}');
        if (a >= 0 && b > a && text.indexOf("vault", a) > 0) {
            String json = text.substring(a, b + 1);
            if (!VaultCrypto.detect(json.getBytes(StandardCharsets.UTF_8)).kind.equals("unknown")) return json;
        }
        return null;
    }

    private static int lastGap(String s) {
        int end = s.length();
        while (end > 0 && Character.isWhitespace(s.charAt(end - 1))) end--;
        for (int i = end - 1; i > 0; i--) if (Character.isWhitespace(s.charAt(i))) return i;
        return -1;
    }

    /** password, legacy-text, post-quantum, core-lock, public-key, private-key, core-recap, qr or unknown. */
    static String kind(byte[] raw) {
        String k = VaultCrypto.detect(raw).kind;
        if (k.equals("unknown") && raw.length < 100_000 && QR.matcher(new String(raw, StandardCharsets.UTF_8)).find()) return "qr";
        return k;
    }

    // ---------------------------------------------------------------- passwords

    private static final String LETTERS = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ";
    private static final String DIGITS = "23456789";
    private static final String SYMBOLS = "!#$%&*+-=?@_";

    static String password(int length, boolean symbols) {
        SecureRandom r = new SecureRandom();
        String all = LETTERS + DIGITS + (symbols ? SYMBOLS : "");
        while (true) {
            StringBuilder s = new StringBuilder(length);
            for (int i = 0; i < length; i++) s.append(all.charAt(r.nextInt(all.length())));
            boolean lower = false, upper = false, digit = false, symbol = false;
            for (int i = 0; i < length; i++) {
                char c = s.charAt(i);
                if (c >= 'a' && c <= 'z') lower = true;
                else if (c >= 'A' && c <= 'Z') upper = true;
                else if (c >= '0' && c <= '9') digit = true;
                else symbol = true;
            }
            if (lower && upper && digit && (symbol || !symbols)) return s.toString();
        }
    }

    /** 0 too short, 1 weak, 2 fair, 3 strong: a hint while typing, it blocks nothing beyond the minimum length. */
    static int strength(String p, int min) {
        int len = p.codePointCount(0, p.length());
        if (len < min) return 0;
        boolean lower = false, upper = false, digit = false, other = false;
        java.util.Set<Integer> distinct = new java.util.HashSet<>();
        int runs = 0, prev = -5;
        for (int i = 0; i < p.length(); ) {
            int c = p.codePointAt(i);
            i += Character.charCount(c);
            distinct.add(c);
            if (Math.abs(c - prev) <= 1) runs++;
            prev = c;
            if (Character.isLowerCase(c)) lower = true;
            else if (Character.isUpperCase(c)) upper = true;
            else if (Character.isDigit(c)) digit = true;
            else other = true;
        }
        int pool = (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (other ? 25 : 0);
        double bits = Math.min(len - runs, distinct.size() * 2.0) * (Math.log(Math.max(2, pool)) / Math.log(2));
        return bits < 45 ? 1 : bits < 72 ? 2 : 3;
    }

    // ------------------------------------------------------------------- photos

    static boolean isJpeg(byte[] b) {
        return b.length > 4 && (b[0] & 0xFF) == 0xFF && (b[1] & 0xFF) == 0xD8 && (b[2] & 0xFF) == 0xFF;
    }

    /**
     * Removes place, date, camera and every other EXIF/XMP/IPTC field from a JPEG without recompressing it.
     * Only the orientation is written back, otherwise the photo would show up rotated. Anything unusual in
     * the structure: the bytes come back unchanged.
     */
    static byte[] stripPhoto(byte[] b) {
        if (!isJpeg(b)) return b;
        ByteArrayOutputStream out = new ByteArrayOutputStream(b.length);
        int orientation = 0, at = 2;
        ByteArrayOutputStream segments = new ByteArrayOutputStream();
        while (true) {
            if (at + 4 > b.length || (b[at] & 0xFF) != 0xFF) return b;
            int marker = b[at + 1] & 0xFF;
            if (marker == 0xFF) { at++; continue; }
            if (marker == 0xDA) break;
            int len = ((b[at + 2] & 0xFF) << 8) | (b[at + 3] & 0xFF);
            if (len < 2 || at + 2 + len > b.length) return b;
            if (marker == 0xE1) {
                int o = orientation(b, at + 4, at + 2 + len);
                if (o > 0) orientation = o;
            } else if (marker != 0xED && marker != 0xFE) {
                segments.write(b, at, len + 2);
            }
            at += len + 2;
        }
        out.write(0xFF);
        out.write(0xD8);
        if (orientation > 1) {
            byte[] exif = {(byte) 0xFF, (byte) 0xE1, 0, 34, 'E', 'x', 'i', 'f', 0, 0, 'M', 'M', 0, 42, 0, 0, 0, 8, 0, 1, 1, 0x12, 0, 3, 0, 0, 0, 1, 0, (byte) orientation, 0, 0, 0, 0, 0, 0};
            out.write(exif, 0, exif.length);
        }
        out.write(segments.toByteArray(), 0, segments.size());
        out.write(b, at, b.length - at);
        return out.toByteArray();
    }

    private static int orientation(byte[] b, int from, int to) {
        if (to - from < 20 || b[from] != 'E' || b[from + 1] != 'x' || b[from + 2] != 'i' || b[from + 3] != 'f') return 0;
        int t = from + 6;
        boolean le = b[t] == 'I';
        long ifd = u32(b, t + 4, le);
        if (ifd < 8 || t + ifd + 2 > to) return 0;
        int p = t + (int) ifd, n = u16(b, p, le);
        for (int i = 0; i < n && p + 14 + i * 12 <= to; i++) {
            int e = p + 2 + i * 12;
            if (u16(b, e, le) == 0x112) {
                int v = u16(b, e + 8, le);
                return v >= 1 && v <= 8 ? v : 0;
            }
        }
        return 0;
    }

    private static int u16(byte[] b, int i, boolean le) {
        return le ? (b[i] & 0xFF) | (b[i + 1] & 0xFF) << 8 : (b[i] & 0xFF) << 8 | (b[i + 1] & 0xFF);
    }

    private static long u32(byte[] b, int i, boolean le) {
        return le ? u16(b, i, true) | (long) u16(b, i + 2, true) << 16 : (long) u16(b, i, false) << 16 | u16(b, i + 2, false);
    }

    /** Only the name of a file: no folders, no characters a file system refuses, no invisible direction marks. */
    static String safeName(String name) {
        String base = name == null ? "" : name;
        int cut = Math.max(base.lastIndexOf('/'), base.lastIndexOf('\\'));
        if (cut >= 0) base = base.substring(cut + 1);
        base = base.replaceAll("[\\u0000-\\u001f\\u007f-\\u009f\\u200e\\u200f\\u2028-\\u202e\\u2066-\\u2069<>:\"|?*]", "_").trim();
        if (base.isEmpty() || base.matches("\\.+")) return "file";
        if (base.length() > 120) {
            int dot = base.lastIndexOf('.');
            String ext = dot > 0 && base.length() - dot <= 12 ? base.substring(dot) : "";
            base = base.substring(0, 120 - ext.length()) + ext;
        }
        return base;
    }

    /** First characters of a key id in groups, to compare aloud with the other person. */
    static String fingerprint(String keyId) {
        byte[] b;
        try {
            b = Base64.getDecoder().decode(keyId);
        } catch (IllegalArgumentException e) {
            return keyId;
        }
        StringBuilder s = new StringBuilder();
        for (int i = 0; i < Math.min(12, b.length); i++) {
            if (i > 0 && i % 2 == 0) s.append(' ');
            s.append(String.format(java.util.Locale.ROOT, "%02X", b[i]));
        }
        return s.toString();
    }

    static void wipe(byte[] b) {
        if (b != null) Arrays.fill(b, (byte) 0);
    }
}
