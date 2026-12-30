package com.vaultsemplice.keyboard;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * Vault QR on Android: opens the shared samples of the website (tests/vectors/vault-qr.json, also
 * opened by the CLI, Windows and macOS/Linux apps), round trips, refusals with the same error codes
 * and the same reading of the content (link, Wi-Fi, text).
 */
public class VaultQrTest {
    private static final File VECTORS = new File("src/test/resources/vectors/vault-qr.json");

    private interface Op { void run() throws Exception; }

    private static String code(Op op) {
        try {
            op.run();
            return "nessun errore";
        } catch (VaultException e) {
            return e.code;
        } catch (Exception e) {
            return e.getClass().getSimpleName();
        }
    }

    @Test
    public void opensTheSharedSamples() throws Exception {
        assertTrue("campioni non trovati: " + VECTORS.getAbsolutePath(), VECTORS.exists());
        JSONArray vectors = new JSONObject(new String(Files.readAllBytes(VECTORS.toPath()), StandardCharsets.UTF_8)).getJSONArray("vectors");
        assertEquals(6, vectors.length());
        for (int i = 0; i < vectors.length(); i++) {
            JSONObject v = vectors.getJSONObject(i);
            assertEquals(v.getString("name"), v.getString("content"), VaultQr.open(v.getString("link"), v.getString("password")));
            assertEquals(v.getString("name"), v.getString("content"), VaultQr.open(v.getString("code"), v.getString("password")));
            assertEquals("wrong_password", code(() -> VaultQr.open(v.getString("code"), v.getString("password") + "x")));
        }
    }

    @Test
    public void roundTripAndLink() throws Exception {
        String wifi = VaultQr.wifiText("Casa; \"5G\"", "pw:segreta", "WPA");
        String link = VaultQr.link(VaultQr.seal(wifi, "password-qr-123"));
        assertTrue(link.startsWith("https://vaultsemplice.com/qr#VQR1."));
        VaultQr.Content c = VaultQr.classify(VaultQr.open(link, "password-qr-123"));
        assertEquals("wifi", c.kind);
        assertEquals("Casa; \"5G\"", c.ssid);
        assertEquals("pw:segreta", c.password);
        assertEquals("WPA", c.security);
        // the /qr page opens the app with ?c=<code>
        String code = link.substring(link.indexOf('#') + 1);
        assertEquals(wifi, VaultQr.open("https://vaultsemplice.com/qr?c=" + code, "password-qr-123"));
        // sample for the other engines (opened afterwards by the website's engine and the Windows app)
        File out = new File("build/keyboard-vectors/vault-qr-android.txt");
        out.getParentFile().mkdirs();
        Files.write(out.toPath(), (link + "\n").getBytes(StandardCharsets.UTF_8));
        // the QR drawing of that link as a grey image (PGM, 8 px per module, 4-module quiet zone), read by a decoder afterwards
        boolean[][] m = VaultQr.matrix(link);
        int size = (m.length + 8) * 8;
        StringBuilder pgm = new StringBuilder("P2\n" + size + " " + size + "\n255\n");
        for (int y = 0; y < size; y++) {
            for (int x = 0; x < size; x++) {
                int row = y / 8 - 4, col = x / 8 - 4;
                boolean dark = row >= 0 && col >= 0 && row < m.length && col < m.length && m[row][col];
                pgm.append(dark ? "0 " : "255 ");
            }
            pgm.append('\n');
        }
        Files.write(new File(out.getParentFile(), "vault-qr-android.pgm").toPath(), pgm.toString().getBytes(StandardCharsets.US_ASCII));
        // same password typed with a decomposed accent (NFD) opens it
        String nfc = VaultQr.seal("ciao", "caffè password");
        assertEquals("ciao", VaultQr.open(nfc, "caffè password"));
    }

    @Test
    public void refusals() throws Exception {
        assertEquals("short_password", code(() -> VaultQr.seal("x", "corta")));
        assertEquals("empty", code(() -> VaultQr.seal("", "password-qr-123")));
        assertEquals("too_long", code(() -> VaultQr.seal(new String(new char[501]).replace('\0', 'x'), "password-qr-123")));
        assertEquals("bad_content", code(() -> VaultQr.seal("a\u0000b", "password-qr-123")));
        assertEquals("not_vault_qr", code(() -> VaultQr.parse("https://example.org")));
        assertEquals("damaged", code(() -> VaultQr.parse("VQR1.AAAA")));
        String ok = VaultQr.seal("ciao", "password-qr-123");
        byte[] raw = java.util.Base64.getUrlDecoder().decode(ok.substring(5));
        raw[1] = 30; // 2^30 KiB: a forged code must not freeze the phone
        assertEquals("unsupported", code(() -> VaultQr.parse("VQR1." + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(raw))));
        byte[] huge = java.util.Arrays.copyOf(java.util.Base64.getUrlDecoder().decode(ok.substring(5)), VaultQr.MAX_CODE_BYTES + 16);
        assertEquals("damaged", code(() -> VaultQr.parse("VQR1." + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(huge))));
        assertEquals("damaged", code(() -> VaultQr.parse(new String(new char[70000]).replace('\0', ' ') + ok)));
        assertEquals("short_password", code(() -> VaultQr.seal("x", "e\u0301e\u0301e\u0301e\u0301e\u0301")));
        raw[1] = 16; raw[0] = 2;
        assertEquals("unsupported", code(() -> VaultQr.parse("VQR1." + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(raw))));
    }

    @Test
    public void classifyLikeTheOtherApps() {
        VaultQr.Content a = VaultQr.classify("https://Example.org");
        assertEquals("link", a.kind);
        assertEquals("example.org", a.host);
        assertEquals("https://example.org/", a.url);
        assertTrue(a.secure);
        VaultQr.Content b = VaultQr.classify("http://bücher.de/x?y=1");
        assertEquals("xn--bcher-kva.de", b.host);
        assertFalse(b.secure);
        assertEquals("text", VaultQr.classify("https://example.org/a b").kind);
        assertEquals("text", VaultQr.classify("javascript:alert(1)").kind);
        // a user name before the host can disguise the real site: shown as plain text, never as a link
        assertEquals("text", VaultQr.classify("https://www.banca.it@example.org/accedi").kind);
        assertEquals("text", VaultQr.classify("https://utente:segreto@example.org/").kind);
        assertEquals("text", VaultQr.classify("ciao").kind);
    }

    @Test
    public void matrixHasTheExpectedSize() {
        boolean[][] m = VaultQr.matrix(VaultQr.OPEN_URL + "VQR1." + new String(new char[90]).replace('\0', 'A'));
        assertTrue(m.length >= 41 && m.length <= 57 && m.length == m[0].length);
        assertTrue(m[0][0] && m[6][6] && !m[7][7]); // finder pattern corner
    }
}
