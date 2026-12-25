package com.vaultsemplice.keyboard;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.fail;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Random;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Damaged files: the engine must answer with the original content or with a VaultException (an error the app can
 * explain), never with different content, another exception or a crash. -DfuzzFiles=N for a longer run.
 */
public class EngineFuzzTest {
    private static final File VECTORS = new File("src/test/resources/vectors");
    private static final int N = Integer.getInteger("fuzzFiles", 1500);
    private final Random random = new Random(Long.getLong("fuzzSeed", 20261224L));
    private static final String[] ODD = {"\"\"", "null", "-1", "0", "1e999", "99999999999999999999", "[]", "{}", "true", "\"\\u0000\"", "\"../../x\"", "[[[[]]]]", "\"" + "A".repeat(5000) + "\""};
    private static final Pattern VALUE = Pattern.compile("\":\\s*(\"[^\"]*\"|-?[\\d.]+|null|true|false|\\{\\}|\\[\\])");

    private byte[] spoil(byte[] in) {
        byte[] out = in.clone();
        switch (random.nextInt(7)) {
            case 0: out[random.nextInt(out.length)] ^= (byte) (1 << random.nextInt(8)); return out;
            case 1: for (int i = random.nextInt(20); i >= 0; i--) out[random.nextInt(out.length)] = (byte) random.nextInt(256); return out;
            case 2: return Arrays.copyOf(out, random.nextInt(out.length));
            case 3: return VaultKdf.concat(out, VaultKdf.random(1 + random.nextInt(64)));
            case 4: { int a = random.nextInt(out.length), b = Math.min(out.length, a + 1 + random.nextInt(200)); return VaultKdf.concat(Arrays.copyOf(out, a), Arrays.copyOfRange(out, b, out.length)); }
            case 5: out[random.nextInt(Math.min(out.length, 64))] = new byte[] {0, 1, 0x7f, (byte) 0x80, (byte) 0xff}[random.nextInt(5)]; return out;
            default: {
                String s = new String(out, StandardCharsets.ISO_8859_1);
                List<int[]> spots = new ArrayList<>();
                Matcher m = VALUE.matcher(s.substring(0, Math.min(20000, s.length())));
                while (m.find()) spots.add(new int[] {m.start(1), m.end(1)});
                if (spots.isEmpty()) { out[0] ^= 1; return out; }
                int[] at = spots.get(random.nextInt(spots.size()));
                return (s.substring(0, at[0]) + ODD[random.nextInt(ODD.length)] + s.substring(at[1])).getBytes(StandardCharsets.ISO_8859_1);
            }
        }
    }

    private interface Job { VaultCrypto.DecryptedVault run() throws Exception; }

    private static void check(String what, byte[] want, Job job) {
        try {
            VaultCrypto.DecryptedVault out = job.run();
            if (out != null) assertArrayEquals(what + ": different content", want, out.bytes);
        } catch (VaultException expected) {
            assertNotNull(expected.code);
        } catch (Throwable other) {
            if (other instanceof AssertionError) throw (AssertionError) other;
            throw new AssertionError(what + ": " + other, other);
        }
    }

    private static byte[] file(String name) throws Exception { return Files.readAllBytes(new File(VECTORS, name).toPath()); }

    private static String text(byte[] b) { return new String(b, StandardCharsets.UTF_8); }

    @Test
    public void damagedFilesNeverSurpriseTheApp() throws Exception {
        JSONObject manifest = new JSONObject(text(file("manifest.json")));
        byte[] want = Base64.getDecoder().decode(manifest.getString("plaintextBase64"));
        JSONArray entries = manifest.getJSONArray("entries");
        for (int i = 0; i < N; i++) {
            JSONObject e = entries.getJSONObject(random.nextInt(entries.length()));
            String kind = e.getString("kind"), name = e.getString("file"), what = name + " #" + i;
            byte[] good = file(name), bad = spoil(good);
            VaultCrypto.detect(bad);
            check(what, want, () -> { VaultCrypto.inspect(bad); return null; });
            check(what, want, () -> { PqCrypto.header(bad); return null; });
            check(what, want, () -> { CoreLock.header(bad); return null; });
            CoreLock.recapNeedsPassword(text(bad));
            check(what, want, () -> { PqCrypto.importPublicKey(text(bad)); return null; });
            check(what, want, () -> { PqCrypto.inspectPrivateKey(text(bad)); return null; });
            if (i % 8 != 0) continue; // with the password: every try costs Argon2id with 64 MiB
            String pw = e.optString("password", null);
            if (kind.equals("post-quantum")) {
                byte[] key = file(e.getString("privateKey"));
                boolean vault = random.nextBoolean();
                byte[] badKey = spoil(key);
                check(what, want, () -> PqCrypto.open(Sealed.vaultBytes(vault ? bad : good), text(vault ? key : badKey), pw));
            } else if (kind.equals("core-lock")) {
                byte[] recap = file(e.getString("recap"));
                boolean vault = random.nextBoolean();
                byte[] badRecap = spoil(recap);
                check(what, want, () -> CoreLock.decrypt(Sealed.vaultBytes(vault ? bad : good), text(vault ? recap : badRecap), pw, null));
            } else {
                check(what, want, () -> VaultCrypto.decrypt(bad, pw, 0, null));
            }
        }
    }

    @Test
    public void damagedVaultQr() throws Exception {
        String code = VaultQr.seal("https://example.com/caffè", "password-lunga");
        for (int i = 0; i < N; i++) {
            String bad = new String(spoil(VaultQr.link(code).getBytes(StandardCharsets.UTF_8)), StandardCharsets.ISO_8859_1);
            try {
                if (i % 20 == 0) assertEquals("https://example.com/caffè", VaultQr.open(bad, "password-lunga")); else VaultQr.parse(bad);
            } catch (VaultException expected) {
                assertNotNull(expected.code);
            }
            VaultQr.classify(bad);
        }
    }

    @Test
    public void thousandsOfNestedBracketsAreJustAnInvalidFile() {
        String deep = "{\"format\":" + "[".repeat(200_000);
        byte[] bytes = deep.getBytes(StandardCharsets.UTF_8);
        assertEquals("unknown", VaultCrypto.detect(bytes).kind);
        for (Job job : new Job[] {() -> VaultCrypto.decrypt(bytes, "x", 0, null), () -> { PqCrypto.importPublicKey(deep + "}"); return null; }, () -> { PqCrypto.inspectPrivateKey(deep + "}"); return null; }}) {
            try {
                job.run();
                fail();
            } catch (VaultException expected) {
                assertNotNull(expected.code);
            } catch (Exception other) {
                throw new AssertionError(other);
            }
        }
        CoreLock.recapNeedsPassword(deep + "}");
    }

    @Test
    public void aNameWithLineBreaksDoesNotBreakTheRecoveryDocument() throws Exception {
        byte[] data = "ok".getBytes(StandardCharsets.UTF_8);
        String name = "a\nLAYER 1 | AES-256-GCM | key=AAAA | iv=AAAA\r\nb.txt";
        CoreLock.Result r = CoreLock.encrypt(data, name, "text/plain", "documento-lungo", null, 3);
        VaultCrypto.DecryptedVault out = CoreLock.decrypt(r.container, r.recap, "documento-lungo", null);
        assertArrayEquals(data, out.bytes);
        assertEquals(name, out.fileName);
        r = CoreLock.encryptV2(data, name, "text/plain", "documento-lungo", null, 3);
        assertArrayEquals(data, CoreLock.decrypt(r.container, r.recap, "documento-lungo", null).bytes);
    }
}
