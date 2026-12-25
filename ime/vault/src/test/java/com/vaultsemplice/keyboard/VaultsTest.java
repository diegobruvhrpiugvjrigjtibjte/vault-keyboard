package com.vaultsemplice.keyboard;

import static org.junit.Assert.*;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.Test;

/** What the panel adds to the shared engine: vaults found in chats, passwords, photo data, names. */
public class VaultsTest {
    private static final String PASS = "una password lunga";

    private static String armored(String text) throws Exception {
        return Sealed.armor(VaultCrypto.encryptWithMeta(text.getBytes(StandardCharsets.UTF_8), "message.txt", "text/plain", PASS, VaultCrypto.LEVELS[0], null, 0).vault);
    }

    private static String open(String found) throws Exception {
        return new String(VaultCrypto.decrypt(found.getBytes(StandardCharsets.UTF_8), PASS, 0, java.util.Map.of()).bytes, StandardCharsets.UTF_8);
    }

    @Test
    public void findsTheVaultInsideAChat() throws Exception {
        String v = armored("Ci vediamo alle 8 🔐");
        for (String chat : new String[] {v, "\n " + v + " \n", "[24/12, 18:02] Anna: " + v, "guarda qui: " + v + "\n\nci sentiamo dopo",
            v + " ok", v.replaceAll("(.{60})", "$1\n")}) {
            String found = Vaults.find(chat);
            assertNotNull(chat.substring(0, 20), found);
            assertEquals("Ci vediamo alle 8 🔐", open(found));
        }
    }

    @Test
    public void ordinaryTextIsNotAVault() {
        for (String s : new String[] {null, "", "ciao", "Oggi ho visto un vault in un film, bello davvero!", "{\"vault\": 1, \"altro\": \"testo qualunque\"}",
            "https://vaultsemplice.com/qr", "VlNWTFQ0 non è finito", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
            assertNull(s, Vaults.find(s));
    }

    @Test(timeout = 5000)
    public void longTextsDoNotStopTheKeyboard() {
        assertNull(Vaults.find("VlNWTFQ0 ".repeat(20_000)));
        assertNull(Vaults.find("{vault ".repeat(20_000)));
    }

    @Test
    public void findsQrLinks() throws Exception {
        String link = VaultQr.link(VaultQr.seal("https://example.com/a?b=c", PASS));
        String found = Vaults.find("Ecco il codice: " + link + " ciao");
        assertEquals("qr", Vaults.kind(found.getBytes(StandardCharsets.UTF_8)));
        assertEquals("https://example.com/a?b=c", VaultQr.open(found, PASS));
    }

    @Test
    public void linksAndTextsInQrCodes() {
        assertEquals("link", VaultQr.classify("https://example.com/percorso?x=1").kind);
        for (String s : new String[] {"https://example.com/un percorso", "https://example.com/\u00a0x", "https://example.com/\u2003x", "https://example.com/\nx", "javascript:alert(1)", "ciao"})
            assertEquals(s, "text", VaultQr.classify(s).kind);
    }

    /** Android's regular expressions refuse some flags that Java accepts: here it once broke every link in a QR code. */
    @Test
    public void noPatternThatAndroidRefuses() throws Exception {
        try (Stream<Path> all = Files.walk(new File("src/main/java").toPath())) {
            for (Path p : all.filter(x -> x.toString().endsWith(".java")).collect(Collectors.toList())) {
                String s = Files.readString(p);
                assertFalse(p.toString(), s.contains("UNICODE_CHARACTER_CLASS") || s.matches("(?s).*\"[^\"\n]*\\(\\?[a-z]*U[a-zA-Z]*[):].*"));
            }
        }
    }

    @Test
    public void passwords() {
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (int i = 0; i < 500; i++) {
            String p = Vaults.password(12, i % 2 == 0);
            assertEquals(12, p.length());
            assertEquals(i % 2 == 0, p.matches(".*[^A-Za-z0-9].*"));
            assertTrue(p.matches(".*[a-z].*") && p.matches(".*[A-Z].*") && p.matches(".*[0-9].*"));
            assertTrue(seen.add(p));
        }
        assertEquals(0, Vaults.strength("breve", 8));
        assertEquals(1, Vaults.strength("aaaaaaaaaaaaaaaa", 8));
        assertEquals(1, Vaults.strength("12345678", 8));
        assertEquals(3, Vaults.strength(Vaults.password(20, true), 8));
    }

    private static byte[] jpeg(int orientation) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] exif = ("Exif\0\0MM\0*\0\0\0\10\0\1\1\22\0\3\0\0\0\1\0" + (char) orientation + "\0\0\0\0\0\0GPS 41.9N 12.5E").getBytes(StandardCharsets.ISO_8859_1);
        o.writeBytes(new byte[] {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xE1, 0, (byte) (exif.length + 2)});
        o.writeBytes(exif);
        o.writeBytes(new byte[] {(byte) 0xFF, (byte) 0xFE, 0, 6, 'n', 'o', 't', 'a', (byte) 0xFF, (byte) 0xDB, 0, 4, 1, 2, (byte) 0xFF, (byte) 0xDA, 0, 2, 9, 9, 9, (byte) 0xFF, (byte) 0xD9});
        return o.toByteArray();
    }

    @Test
    public void photosLoseThePlaceButStayUpright() {
        for (int orientation = 1; orientation <= 8; orientation++) {
            byte[] clean = Vaults.stripPhoto(jpeg(orientation));
            String s = new String(clean, StandardCharsets.ISO_8859_1);
            assertFalse(s.contains("GPS") || s.contains("nota"));
            assertTrue(Vaults.isJpeg(clean));
            assertTrue(s.endsWith(new String(new byte[] {(byte) 0xFF, (byte) 0xDB, 0, 4, 1, 2, (byte) 0xFF, (byte) 0xDA, 0, 2, 9, 9, 9, (byte) 0xFF, (byte) 0xD9}, StandardCharsets.ISO_8859_1)));
            assertEquals(orientation > 1, s.contains("Exif"));
            assertArrayEquals(clean, Vaults.stripPhoto(clean));
        }
    }

    @Test
    public void damagedPhotosNeverCrash() {
        byte[] whole = jpeg(6);
        for (int cut = 0; cut <= whole.length; cut++) Vaults.stripPhoto(java.util.Arrays.copyOf(whole, cut));
        java.util.Random r = new java.util.Random(7);
        for (int i = 0; i < 50_000; i++) {
            byte[] b = whole.clone();
            for (int k = 0; k < 3; k++) b[2 + r.nextInt(b.length - 2)] = (byte) r.nextInt();
            Vaults.stripPhoto(b);
        }
    }

    @Test
    public void namesStayInTheirFolder() {
        for (String n : List.of("../../x.txt", "/data/x.txt", "..\\x.txt", "C:\\a\\x.txt")) assertEquals("x.txt", Vaults.safeName(n));
        for (String n : List.of("", "..", ".", "a/..", "/")) assertEquals("file", Vaults.safeName(n));
        assertEquals("file", Vaults.safeName(null));
        assertFalse(Vaults.safeName("foto\u202egpj.exe").contains("\u202e"));
        String longName = Vaults.safeName("a".repeat(400) + ".jpg.vault");
        assertTrue(longName.length() <= 120 && longName.endsWith(".vault"));
    }
}
