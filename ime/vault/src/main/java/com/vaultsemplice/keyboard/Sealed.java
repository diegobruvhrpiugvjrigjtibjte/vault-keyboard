package com.vaultsemplice.keyboard;

import org.json.JSONObject;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Pattern;

/**
 * Format 4 building blocks, byte-compatible with the shared engine (src/engine/vault-engine.mjs, FORMAT-4.md).
 * Inside every format 4 file the plaintext is a "sealed payload":
 *   uint32 BE metaLength | metadata JSON (UTF-8) | file bytes | zero padding up to padme(length)
 * so neither the metadata nor the exact size of the file can be read without the key.
 */
final class Sealed {
    static final String PASSWORD_MAGIC = "VSVLT4PW";
    static final String PQ_MAGIC = "VSVLT4PQ";
    static final String CORE_MAGIC = "VSCORELK3";
    static final String RECAP_MAGIC = "VSRECAP3";
    static final String RECAP_BEGIN = "-----BEGIN VAULT SEMPLICE RECOVERY-----";
    static final String RECAP_END = "-----END VAULT SEMPLICE RECOVERY-----";
    static final int MAX_META = 16 * 1024;
    private static final long MAX_FILE = 1024L * 1024L * 1024L;
    private static final String[] MAGICS = {PASSWORD_MAGIC, PQ_MAGIC, CORE_MAGIC};
    private static final Pattern ARMOR_LEAD = Pattern.compile("^(VlNWTFQ0|VlNDT1JFTEsz)");
    private static final Pattern B64_ONLY = Pattern.compile("^[A-Za-z0-9+/]*={0,2}$");

    private Sealed() {}

    static final class Opened {
        final JSONObject meta;
        final byte[] data;

        Opened(JSONObject meta, byte[] data) {
            this.meta = meta;
            this.data = data;
        }
    }

    private static int bitLength(long n) {
        return n <= 0 ? 0 : 64 - Long.numberOfLeadingZeros(n);
    }

    /** Padme (Nikitin et al., PURBs, 2019): rounds a length up so that only about log log bits of it stay visible. */
    static long padme(long length) {
        if (length < 0) throw new IllegalArgumentException("padme");
        if (length < 2) return length;
        int e = bitLength(length) - 1;
        int lastBits = e - bitLength(e);
        if (lastBits <= 0) return length;
        long step = 1L << lastBits;
        return (length + step - 1) / step * step;
    }

    /** metaJson: the metadata object as JSON text (written in the same key order as the website). */
    static byte[] seal(String metaJson, byte[] data) throws VaultException {
        byte[] m = metaJson.getBytes(StandardCharsets.UTF_8);
        if (m.length > MAX_META) throw new VaultException("invalid", "Metadata too large.");
        long total = padme(4L + m.length + data.length);
        if (total > Integer.MAX_VALUE - 64) throw new VaultException("tooLarge", "File too large.");
        byte[] out = new byte[(int) total];
        ByteBuffer.wrap(out, 0, 4).putInt(m.length);
        System.arraycopy(m, 0, out, 4, m.length);
        System.arraycopy(data, 0, out, 4 + m.length, data.length);
        return out;
    }

    static Opened unseal(byte[] plain) throws VaultException {
        if (plain.length < 4) throw bad();
        long n = ByteBuffer.wrap(plain, 0, 4).getInt() & 0xFFFFFFFFL;
        if (n < 2 || n > MAX_META || 4 + n > plain.length) throw bad();
        JSONObject meta;
        try {
            meta = Js.object(new String(plain, 4, (int) n, StandardCharsets.UTF_8));
        } catch (Exception error) {
            throw bad();
        }
        Long size = Js.getLong(meta, "size");
        if (size == null || size < 0) throw bad();
        long end = 4 + n + size;
        if (end > plain.length || padme(end) != plain.length) throw bad();
        for (long i = end; i < plain.length; i++) if (plain[(int) i] != 0) throw bad();
        return new Opened(meta, Arrays.copyOfRange(plain, (int) (4 + n), (int) end));
    }

    private static VaultException bad() {
        return new VaultException("invalid", "Invalid vault.");
    }

    static boolean startsWith(byte[] b, String magic) {
        if (b == null || b.length < magic.length()) return false;
        for (int i = 0; i < magic.length(); i++) if (b[i] != (byte) magic.charAt(i)) return false;
        return true;
    }

    /** True for a format 4 file (VSVLT4PW, VSVLT4PQ or a Core Lock 3 container). */
    static boolean isSealed(byte[] b) {
        for (String m : MAGICS) if (startsWith(b, m)) return true;
        return false;
    }

    /**
     * Text armor: a format 4 file written as base64 (the website's text tool, a vault pasted from an e-mail).
     * Returns the binary file, or null when the text is not one.
     */
    static byte[] dearmor(String text) {
        if (text == null) return null;
        StringBuilder sb = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (!Character.isWhitespace(c) && c != '\uFEFF') sb.append(c);
        }
        String s = sb.toString();
        if (!ARMOR_LEAD.matcher(s).find() || s.length() % 4 != 0 || !B64_ONLY.matcher(s).matches()) return null;
        byte[] out;
        try {
            out = Base64.getDecoder().decode(s);
        } catch (IllegalArgumentException error) {
            return null;
        }
        return out.length <= MAX_FILE + 4096 && isSealed(out) ? out : null;
    }

    static byte[] dearmor(byte[] bytes) {
        if (bytes == null || bytes.length > 2 * MAX_FILE) return null;
        int i = bytes.length >= 3 && (bytes[0] & 0xFF) == 0xEF && (bytes[1] & 0xFF) == 0xBB && (bytes[2] & 0xFF) == 0xBF ? 3 : 0;
        while (i < bytes.length && i < 64 && (bytes[i] == ' ' || bytes[i] == '\t' || bytes[i] == '\r' || bytes[i] == '\n')) i++;
        int n = Math.min(16, bytes.length - i);
        if (n < 8) return null;
        if (!ARMOR_LEAD.matcher(new String(bytes, i, n, StandardCharsets.US_ASCII)).find()) return null;
        return dearmor(new String(bytes, StandardCharsets.UTF_8));
    }

    /** The binary file when the bytes are an armored format 4 vault, otherwise the bytes as they are. */
    static byte[] vaultBytes(byte[] bytes) {
        if (isSealed(bytes)) return bytes;
        byte[] d = dearmor(bytes);
        return d != null ? d : bytes;
    }

    /** Base64 in 76-character lines, as the website writes it in its PDF. */
    static String armor(byte[] vault) {
        String s = Base64.getEncoder().encodeToString(vault);
        StringBuilder sb = new StringBuilder(s.length() + s.length() / 76 + 2);
        for (int i = 0; i < s.length(); i += 76) {
            if (i > 0) sb.append('\n');
            sb.append(s, i, Math.min(s.length(), i + 76));
        }
        return sb.toString();
    }

    static VaultKdf.Argon2 checkArgon2(long memory, int iterations, int parallelism) throws VaultException {
        if (memory < 8192 || memory > 262144 || iterations < 1 || iterations > 10 || parallelism < 1 || parallelism > 4) {
            throw new VaultException("invalid", "Invalid key derivation parameters.");
        }
        return new VaultKdf.Argon2((int) memory, iterations, parallelism);
    }

    static String hex(byte[] b, int offset, int length) {
        StringBuilder sb = new StringBuilder(length * 2);
        for (int i = offset; i < offset + length; i++) {
            sb.append(Character.forDigit((b[i] >> 4) & 0xF, 16)).append(Character.forDigit(b[i] & 0xF, 16));
        }
        return sb.toString();
    }
}
