package com.vaultsemplice.keyboard;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.Normalizer;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * Formats 4 and 3 on Android: same bytes as the website, the CLI and the desktop apps.
 * - opens every sample of the website (tests/vectors: every format written by every version);
 * - round trips and refusals with the same error codes as the shared engine;
 * - writes Android samples to build/keyboard-vectors, checked afterwards by the website's engine
 *   (node scripts/vault-vectors.mjs verify) and by the Windows app (VaultSemplice.Tools verify).
 */
public class FormatInteropTest {
    private static final File SITE_VECTORS = new File("src/test/resources/vectors");
    private static final byte[] PLAIN = "Android formato 3: caffè, 東京, \"virgolette\" \\ fine\n".getBytes(StandardCharsets.UTF_8);
    private static final String PW = "password-lunga-1";

    private static String code(ThrowingRunnable r) {
        try {
            r.run();
            return "nessun errore";
        } catch (VaultException e) {
            return e.code;
        } catch (Exception e) {
            return e.getClass().getSimpleName() + ": " + e.getMessage();
        }
    }

    interface ThrowingRunnable {
        void run() throws Exception;
    }

    @Test
    public void opensEverySampleOfTheWebsite() throws Exception {
        assertTrue("campioni del sito non trovati in " + SITE_VECTORS.getAbsolutePath(), new File(SITE_VECTORS, "manifest.json").exists());
        JSONObject manifest = new JSONObject(new String(Files.readAllBytes(new File(SITE_VECTORS, "manifest.json").toPath()), StandardCharsets.UTF_8));
        byte[] want = Base64.getDecoder().decode(manifest.getString("plaintextBase64"));
        JSONArray entries = manifest.getJSONArray("entries");
        assertEquals(19, entries.length());
        for (int i = 0; i < entries.length(); i++) {
            JSONObject e = entries.getJSONObject(i);
            byte[] bytes = Files.readAllBytes(new File(SITE_VECTORS, e.getString("file")).toPath());
            String kind = e.getString("kind");
            VaultCrypto.Detected d = VaultCrypto.detect(bytes);
            assertEquals(e.getString("file"), kind, d.kind);
            assertEquals(e.getString("file"), e.getInt("version"), d.version);
            VaultCrypto.DecryptedVault out;
            if (kind.equals("password") || kind.equals("legacy-text")) {
                out = VaultCrypto.decrypt(bytes, e.getString("password"), 0, null);
            } else if (kind.equals("post-quantum")) {
                out = PqCrypto.open(Sealed.vaultBytes(bytes), read(new File(SITE_VECTORS, e.getString("privateKey"))), e.getString("password"));
            } else {
                out = CoreLock.decrypt(Sealed.vaultBytes(bytes), read(new File(SITE_VECTORS, e.getString("recap"))), e.optString("password", null), null);
            }
            assertArrayEquals(e.getString("file"), want, out.bytes);
            assertEquals(e.getString("file"), "vettore.txt", out.fileName);
        }
    }

    private static boolean readable(byte[] b, String... needles) {
        String t = new String(b, StandardCharsets.ISO_8859_1);
        for (String n : needles) if (t.contains(n)) return true;
        return false;
    }

    @Test
    public void padmeLikeTheWebsite() {
        long[] in = {0, 1, 2, 9, 100, 1000, 65537};
        long[] want = {0, 1, 2, 10, 104, 1024, 67584};
        for (int i = 0; i < in.length; i++) assertEquals(want[i], Sealed.padme(in[i]));
    }

    @Test
    public void passwordVaultsFormat4() throws Exception {
        for (String level : VaultCrypto.LEVELS) {
            byte[] v = VaultCrypto.encrypt(PLAIN, "segreto \"b\".txt", "text/plain", PW, level, null, 0);
            assertEquals("password", VaultCrypto.detect(v).kind);
            assertEquals(4, VaultCrypto.detect(v).version);
            assertEquals(4, VaultCrypto.inspect(v).version);
            assertEquals(VaultCrypto.level(level).iterations, v[12]);
            assertFalse(readable(v, "segreto", "text/plain", "fileName", "{\"file"));
            VaultCrypto.DecryptedVault o = VaultCrypto.decrypt(v, PW, 0, null);
            assertArrayEquals(PLAIN, o.bytes);
            assertEquals("segreto \"b\".txt", o.fileName);
            assertEquals(level, o.meta.getString("securityLevel"));
            assertEquals("auth", code(() -> VaultCrypto.decrypt(v, "sbagliata-123", 0, null)));
        }
        byte[] v = VaultCrypto.encrypt(PLAIN, "a.txt", "text/plain", PW, "standard", null, 0);
        byte[] head = v.clone();
        head[20] ^= 1; // a byte of the salt (authenticated as associated data)
        assertEquals("auth", code(() -> VaultCrypto.decrypt(head, PW, 0, null)));
        byte[] body = v.clone();
        body[body.length - 1] ^= 1;
        assertEquals("auth", code(() -> VaultCrypto.decrypt(body, PW, 0, null)));
        assertArrayEquals(PLAIN, VaultCrypto.decrypt(Sealed.armor(v), PW).bytes);
        assertArrayEquals(PLAIN, VaultCrypto.decrypt(Sealed.armor(v).getBytes(StandardCharsets.UTF_8), PW, 0, null).bytes);
        assertEquals(4, VaultCrypto.detect(Sealed.armor(v).getBytes(StandardCharsets.UTF_8)).version);
        byte[] nfc = VaultCrypto.encrypt(PLAIN, "n.txt", "text/plain", "caffè-lungo-1", "standard", null, 0);
        assertArrayEquals(PLAIN, VaultCrypto.decrypt(nfc, Normalizer.normalize("caffè-lungo-1", Normalizer.Form.NFD), 0, null).bytes);
        byte[] expired = VaultCrypto.encrypt(PLAIN, "a", "text/plain", PW, "standard", "2020-01-01T00:00:00.000Z", 0);
        assertEquals("expired", code(() -> VaultCrypto.decrypt(expired, PW, 0, null)));
        VaultCrypto.Created limited = VaultCrypto.encryptWithMeta(PLAIN, "a", "text/plain", PW, "standard", null, 2);
        Map<String, Integer> counts = new HashMap<>();
        counts.put(limited.meta.getString("id"), 1);
        assertArrayEquals(PLAIN, VaultCrypto.decrypt(limited.vault, PW, 0, counts).bytes);
        counts.put(limited.meta.getString("id"), 2);
        assertEquals("maxOpens", code(() -> VaultCrypto.decrypt(limited.vault, PW, 0, counts)));
    }

    @Test
    public void passwordVaultsFormat3() throws Exception {
        for (String level : VaultCrypto.LEVELS) {
            String v = VaultCrypto.encryptV3(PLAIN, "a \"b\".txt", "text/plain", PW, level, null, 0);
            VaultCrypto.Info info = VaultCrypto.inspect(v);
            assertEquals(3, info.version);
            assertEquals(level, info.meta.getString("securityLevel"));
            assertArrayEquals(PLAIN, VaultCrypto.decrypt(v, PW).bytes);
            assertEquals("auth", code(() -> VaultCrypto.decrypt(v, "sbagliata-123")));
        }
        String compat = VaultCrypto.encryptCompatible(PLAIN, "c.txt", "text/plain", PW, null, 0);
        assertEquals(2, VaultCrypto.inspect(compat).version);
        assertEquals(250000, new JSONObject(compat).getInt("iterations"));
        assertArrayEquals(PLAIN, VaultCrypto.decrypt(compat, PW).bytes);

        String nfc = VaultCrypto.encryptV3(PLAIN, "n.txt", "text/plain", "caffè-lungo-1", "standard", null, 0);
        assertArrayEquals(PLAIN, VaultCrypto.decrypt(nfc, Normalizer.normalize("caffè-lungo-1", Normalizer.Form.NFD)).bytes);

        JSONObject outer = new JSONObject(VaultCrypto.encryptV3(PLAIN, "a.txt", "text/plain", PW, "standard", null, 0));
        outer.put("header", outer.getString("header").replace("\"fileName\":\"a.txt\"", "\"fileName\":\"b.txt\""));
        assertEquals("auth", code(() -> VaultCrypto.decrypt(outer.toString(), PW)));
        outer.put("version", 4);
        assertEquals("unsupported", code(() -> VaultCrypto.decrypt(outer.toString(), PW)));

        String expired = VaultCrypto.encryptV3(PLAIN, "a", "text/plain", PW, "standard", "2020-01-01T00:00:00.000Z", 0);
        assertEquals("expired", code(() -> VaultCrypto.decrypt(expired, PW)));
        String limited = VaultCrypto.encryptV3(PLAIN, "a", "text/plain", PW, "standard", null, 2);
        assertEquals("maxOpens", code(() -> VaultCrypto.decrypt(limited, PW, 2)));
        assertArrayEquals(PLAIN, VaultCrypto.decrypt(limited, PW, 1).bytes);
    }

    @Test
    public void hybridKeysAndPostQuantumVaults() throws Exception {
        PqCrypto.KeyFiles keys = PqCrypto.createKeyFiles("chiave-privata-1");
        assertEquals(3, PqCrypto.inspectPrivateKey(keys.privateText).version);
        assertFalse(keys.privateText.contains("secretKey"));
        assertEquals("weakPassword", code(() -> PqCrypto.createKeyFiles("corta")));
        PqCrypto.PublicKey pub = PqCrypto.importPublicKey(keys.publicText);
        assertEquals(PqCrypto.HYBRID, pub.algorithm);
        byte[] v = PqCrypto.encrypt(PLAIN, "segreto-pq.txt", "text/plain", pub);
        assertEquals("post-quantum", VaultCrypto.detect(v).kind);
        assertEquals(4, VaultCrypto.detect(v).version);
        assertFalse(readable(v, "segreto", "text/plain", "recipientKeyId", "{\"", keys.keyId));
        VaultCrypto.DecryptedVault opened = PqCrypto.open(v, keys.privateText, "chiave-privata-1");
        assertArrayEquals(PLAIN, opened.bytes);
        assertEquals("segreto-pq.txt", opened.fileName);
        byte[] v3 = PqCrypto.encrypt(PLAIN, "pq.txt", "text/plain", pub, true);
        assertEquals(3, VaultCrypto.detect(v3).version);
        assertArrayEquals(PLAIN, PqCrypto.open(v3, keys.privateText, "chiave-privata-1").bytes);
        assertEquals("keyMismatch", code(() -> PqCrypto.open(v3, PqCrypto.createKeyFiles("terza-chiave-12").privateText, "terza-chiave-12")));
        assertEquals("unlock", code(() -> PqCrypto.open(v, keys.privateText, "sbagliata-12345")));
        PqCrypto.KeyFiles other = PqCrypto.createKeyFiles("altra-chiave-12");
        assertEquals("keyMismatch", code(() -> PqCrypto.open(v, other.privateText, "altra-chiave-12")));
        byte[] tampered = v.clone();
        tampered[tampered.length - 1] ^= 1;
        assertEquals("unlock", code(() -> PqCrypto.open(tampered, keys.privateText, "chiave-privata-1")));
    }

    @Test
    public void coreLock3AndOlder() throws Exception {
        CoreLock.Result r = CoreLock.encrypt(PLAIN, "segreto-core.txt", "text/plain", "documento-sicuro-1", null, 12);
        assertTrue(CoreLock.recapNeedsPassword(r.recap));
        assertFalse(r.recap.contains("LAYER") || r.recap.contains("segreto") || r.recap.contains("{"));
        assertFalse(readable(r.container, "segreto", "core-lock", "\"fileName\""));
        assertEquals("core-lock", VaultCrypto.detect(r.container).kind);
        assertEquals(3, VaultCrypto.detect(r.container).version);
        assertEquals("core-recap", VaultCrypto.detect(r.recap.getBytes(StandardCharsets.UTF_8)).kind);
        VaultCrypto.DecryptedVault opened = CoreLock.decrypt(r.container, r.recap, "documento-sicuro-1", null);
        assertArrayEquals(PLAIN, opened.bytes);
        assertEquals("segreto-core.txt", opened.fileName);
        byte[] tampered = r.container.clone();
        tampered[tampered.length - 1] ^= 1;
        assertEquals("unlock", code(() -> CoreLock.decrypt(tampered, r.recap, "documento-sicuro-1", null)));
        CoreLock.Result old = CoreLock.encryptV2(PLAIN, "o.txt", "text/plain", "documento-sicuro-1", null, 6);
        assertArrayEquals(PLAIN, CoreLock.decrypt(old.container, old.recap, "documento-sicuro-1", null).bytes);
        assertEquals("recapMismatch", code(() -> CoreLock.decrypt(old.container, r.recap, "documento-sicuro-1", null)));
        assertEquals("recapMismatch", code(() -> CoreLock.decrypt(r.container, old.recap, "documento-sicuro-1", null)));
        assertEquals("recapPassword", code(() -> CoreLock.decrypt(r.container, r.recap, "sbagliata-12345", null)));
        CoreLock.Result r2 = CoreLock.encrypt(PLAIN, "d.txt", "text/plain", "documento-sicuro-1", null, 3);
        assertEquals("recapMismatch", code(() -> CoreLock.decrypt(r2.container, r.recap, "documento-sicuro-1", null)));
        assertEquals("weakPassword", code(() -> CoreLock.encrypt(PLAIN, "c.txt", "text/plain", "corta", null, 3)));
    }

    /** Samples made on Android, for the website's engine and the Windows app to open. */
    @Test
    public void writesAndroidSamples() throws Exception {
        File dir = new File("build/keyboard-vectors");
        if (dir.exists()) for (File f : dir.listFiles()) f.delete();
        dir.mkdirs();
        String pw = "Vettore-Prova-2026!";
        byte[] plain = Base64.getDecoder().decode(new JSONObject(read(new File(SITE_VECTORS, "manifest.json"))).getString("plaintextBase64"));
        JSONArray entries = new JSONArray();

        // format 4 (what the app writes)
        Files.write(new File(dir, "android-pw-v4-standard.vault").toPath(), VaultCrypto.encrypt(plain, "vettore.txt", "text/plain", pw, "standard", null, 0));
        entries.put(entry("android-pw-v4-standard.vault", "password", 4, pw));
        Files.write(new File(dir, "android-pw-v4-massima.vault").toPath(), VaultCrypto.encrypt(plain, "vettore.txt", "text/plain", pw, "massima", "2099-12-31T23:59:59.000Z", 5));
        entries.put(entry("android-pw-v4-massima.vault", "password", 4, pw));
        write(dir, "android-pw-v4-armored.vault", Sealed.armor(VaultCrypto.encrypt(plain, "vettore.txt", "text/plain", pw, "standard", null, 0)));
        entries.put(entry("android-pw-v4-armored.vault", "password", 4, pw));
        PqCrypto.KeyFiles keys = PqCrypto.createKeyFiles(pw);
        write(dir, "android-hyb.vspriv", keys.privateText);
        write(dir, "android-hyb.vspub", keys.publicText);
        PqCrypto.PublicKey hyb = PqCrypto.importPublicKey(keys.publicText);
        Files.write(new File(dir, "android-pq4.vault").toPath(), PqCrypto.encrypt(plain, "vettore.txt", "text/plain", hyb));
        entries.put(entry("android-pq4.vault", "post-quantum", 4, pw).put("privateKey", "android-hyb.vspriv"));
        CoreLock.Result cl3 = CoreLock.encrypt(plain, "vettore.txt", "text/plain", pw, null, 20);
        Files.write(new File(dir, "android-cl3.vault").toPath(), cl3.container);
        write(dir, "android-cl3.vsrecap", cl3.recap);
        entries.put(entry("android-cl3.vault", "core-lock", 3, pw).put("recap", "android-cl3.vsrecap"));

        // older formats, still written for people with older apps and for the tests
        write(dir, "android-pw-v3-standard.vault", VaultCrypto.encryptV3(plain, "vettore.txt", "text/plain", pw, "standard", null, 0));
        entries.put(entry("android-pw-v3-standard.vault", "password", 3, pw));
        write(dir, "android-pw-v2-compat.vault", VaultCrypto.encryptCompatible(plain, "vettore.txt", "text/plain", pw, null, 0));
        entries.put(entry("android-pw-v2-compat.vault", "password", 2, pw));
        Files.write(new File(dir, "android-pq3.vault").toPath(), PqCrypto.encrypt(plain, "vettore.txt", "text/plain", hyb, true));
        entries.put(entry("android-pq3.vault", "post-quantum", 3, pw).put("privateKey", "android-hyb.vspriv"));
        PqCrypto.KeyPair old = PqCrypto.generateKeyPair(PqCrypto.MLKEM768);
        write(dir, "android-k768.vspriv", PqCrypto.protectPrivateKey(old, pw));
        Files.write(new File(dir, "android-pq2.vault").toPath(), PqCrypto.encrypt(plain, "vettore.txt", "text/plain", old.publicPart()));
        old.wipe();
        entries.put(entry("android-pq2.vault", "post-quantum", 2, pw).put("privateKey", "android-k768.vspriv"));
        CoreLock.Result cl = CoreLock.encryptV2(plain, "vettore.txt", "text/plain", pw, null, 20);
        Files.write(new File(dir, "android-cl2.vault").toPath(), cl.container);
        write(dir, "android-cl2.vsrecap", cl.recap);
        entries.put(entry("android-cl2.vault", "core-lock", 2, pw).put("recap", "android-cl2.vsrecap"));

        JSONObject manifest = new JSONObject();
        manifest.put("producer", "Android app (Java, BouncyCastle)");
        manifest.put("plaintextSha256", new JSONObject(read(new File(SITE_VECTORS, "manifest.json"))).getString("plaintextSha256"));
        manifest.put("plaintextBase64", Base64.getEncoder().encodeToString(plain));
        manifest.put("entries", entries);
        write(dir, "manifest.json", manifest.toString(2));

        // and Android opens its own samples
        for (int i = 0; i < entries.length(); i++) {
            JSONObject e = entries.getJSONObject(i);
            byte[] bytes = Files.readAllBytes(new File(dir, e.getString("file")).toPath());
            VaultCrypto.DecryptedVault out;
            switch (e.getString("kind")) {
                case "password": out = VaultCrypto.decrypt(bytes, pw, 0, null); break;
                case "post-quantum": out = PqCrypto.open(Sealed.vaultBytes(bytes), read(new File(dir, e.getString("privateKey"))), pw); break;
                default: out = CoreLock.decrypt(bytes, read(new File(dir, e.getString("recap"))), pw, null);
            }
            assertArrayEquals(e.getString("file"), plain, out.bytes);
        }
    }

    /** Files written by the Windows app (VaultSemplice.Tools vectors build/windows-vectors), when they are there. */
    @Test
    public void opensWindowsSamplesWhenPresent() throws Exception {
        File dir = new File("build/windows-vectors");
        if (!new File(dir, "manifest.json").exists()) return;
        JSONObject manifest = new JSONObject(read(new File(dir, "manifest.json")));
        byte[] want = Base64.getDecoder().decode(manifest.getString("plaintextBase64"));
        JSONArray entries = manifest.getJSONArray("entries");
        assertTrue(entries.length() >= 11);
        for (int i = 0; i < entries.length(); i++) {
            JSONObject e = entries.getJSONObject(i);
            byte[] bytes = Files.readAllBytes(new File(dir, e.getString("file")).toPath());
            VaultCrypto.Detected d = VaultCrypto.detect(bytes);
            assertEquals(e.getString("file"), e.getString("kind"), d.kind);
            assertEquals(e.getString("file"), e.getInt("version"), d.version);
            VaultCrypto.DecryptedVault out;
            switch (e.getString("kind")) {
                case "password": out = VaultCrypto.decrypt(bytes, e.getString("password"), 0, null); break;
                case "post-quantum": out = PqCrypto.open(Sealed.vaultBytes(bytes), read(new File(dir, e.getString("privateKey"))), e.getString("password")); break;
                default: out = CoreLock.decrypt(Sealed.vaultBytes(bytes), read(new File(dir, e.getString("recap"))), e.getString("password"), null);
            }
            assertArrayEquals(e.getString("file"), want, out.bytes);
            assertEquals(e.getString("file"), "vettore.txt", out.fileName);
        }
    }

    private static JSONObject entry(String file, String kind, int version, String password) throws Exception {
        JSONObject e = new JSONObject();
        e.put("file", file);
        e.put("kind", kind);
        e.put("version", version);
        e.put("password", password);
        e.put("fileName", "vettore.txt");
        return e;
    }

    private static void write(File dir, String name, String text) throws Exception {
        Files.write(new File(dir, name).toPath(), text.getBytes(StandardCharsets.UTF_8));
    }

    private static String read(File f) throws Exception {
        return new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
    }
}
