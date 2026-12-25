package com.vaultsemplice.keyboard;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Key derivation, AES-GCM and encodings shared by every format; byte-compatible with the website's engine. */
final class VaultKdf {
    static final SecureRandom RANDOM = new SecureRandom();

    /** Argon2id parameters (memory in KiB), as written in format 3 files. */
    static final class Argon2 {
        final int memorySize;
        final int iterations;
        final int parallelism;

        Argon2(int memorySize, int iterations, int parallelism) {
            this.memorySize = memorySize;
            this.iterations = iterations;
            this.parallelism = parallelism;
        }

        String toJson(boolean withHashLength) {
            return withHashLength
                ? Js.obj("memorySize", memorySize, "iterations", iterations, "parallelism", parallelism, "hashLength", 32)
                : Js.obj("memorySize", memorySize, "iterations", iterations, "parallelism", parallelism);
        }

        /** Same limits as the shared engine (checkArgon2). */
        static Argon2 fromJson(JSONObject o) throws VaultException {
            Integer m = Js.getInt(o, "memorySize");
            Integer t = Js.getInt(o, "iterations");
            Integer p = Js.getInt(o, "parallelism");
            boolean hashOk = o == null || !o.has("hashLength") || Integer.valueOf(32).equals(Js.getInt(o, "hashLength"));
            if (m == null || t == null || p == null || m < 8192 || m > 262144 || t < 1 || t > 10 || p < 1 || p > 4 || !hashOk) {
                throw new VaultException("invalid", "Invalid key derivation parameters.");
            }
            return new Argon2(m, t, p);
        }
    }

    /** Key files and Core Lock 2 recovery documents. */
    static final Argon2 KEY_FILE = new Argon2(65536, 3, 1);

    private VaultKdf() {}

    static byte[] argon2id(byte[] password, byte[] salt, Argon2 a) {
        Argon2Parameters parameters = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(a.iterations)
            .withMemoryAsKB(a.memorySize)
            .withParallelism(a.parallelism)
            .withSalt(salt)
            .build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(parameters);
        byte[] out = new byte[32];
        generator.generateBytes(password, out);
        return out;
    }

    static byte[] argon2id(String password, byte[] salt, Argon2 a) {
        byte[] pass = password.getBytes(StandardCharsets.UTF_8);
        try {
            return argon2id(pass, salt, a);
        } finally {
            Arrays.fill(pass, (byte) 0);
        }
    }

    /** PBKDF2-HMAC-SHA-256 over the UTF-8 bytes of the password, as Web Crypto does. */
    static byte[] pbkdf2(String password, byte[] salt, int iterations, int keyBits) {
        byte[] pass = password.getBytes(StandardCharsets.UTF_8);
        try {
            PKCS5S2ParametersGenerator generator = new PKCS5S2ParametersGenerator(new SHA256Digest());
            generator.init(pass, salt, iterations);
            return ((KeyParameter) generator.generateDerivedParameters(keyBits)).getKey();
        } finally {
            Arrays.fill(pass, (byte) 0);
        }
    }

    /** Format 3 hashes the NFC form of the password, so every platform agrees. */
    static String nfc(String password) {
        return Normalizer.normalize(password == null ? "" : password, Normalizer.Form.NFC);
    }

    /** Forms tried for files written before format 3, which hashed the raw input. */
    static Set<String> legacyCandidates(String password) {
        String raw = password == null ? "" : password;
        Set<String> out = new LinkedHashSet<>();
        out.add(raw);
        out.add(Normalizer.normalize(raw, Normalizer.Form.NFC));
        out.add(Normalizer.normalize(raw, Normalizer.Form.NFD));
        return out;
    }

    /** Forms tried for key files and recovery documents (the tolerance the website always had). */
    static Set<String> tolerantCandidates(String password) {
        String raw = password == null ? "" : password;
        String t = raw.trim();
        Set<String> out = new LinkedHashSet<>();
        out.add(Normalizer.normalize(raw, Normalizer.Form.NFC));
        out.add(raw);
        out.add(Normalizer.normalize(raw, Normalizer.Form.NFD));
        out.add(Normalizer.normalize(t, Normalizer.Form.NFC));
        out.add(t);
        out.add(Normalizer.normalize(t, Normalizer.Form.NFD));
        return out;
    }

    /** AES-GCM with a 128-bit tag appended to the ciphertext (the Web Crypto layout). */
    static byte[] gcm(boolean encrypt, byte[] key, byte[] iv, byte[] aad, byte[] data) throws Exception {
        // fields read from a damaged file: the same answers on every Android version
        if (iv == null || iv.length != 12) throw new VaultException("invalid", "Invalid nonce.");
        if (!encrypt && data.length < 16) throw new javax.crypto.AEADBadTagException("Too short");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        if (aad != null) cipher.updateAAD(aad);
        return cipher.doFinal(data);
    }

    /** HKDF (RFC 5869) for a 32-byte output: one block. */
    static byte[] hkdf32(String hmac, byte[] ikm, byte[] salt, byte[] info) throws Exception {
        Mac mac = Mac.getInstance(hmac);
        mac.init(new SecretKeySpec(salt, hmac));
        byte[] prk = mac.doFinal(ikm);
        try {
            mac.init(new SecretKeySpec(prk, hmac));
            mac.update(info);
            mac.update((byte) 1);
            return Arrays.copyOf(mac.doFinal(), 32);
        } finally {
            Arrays.fill(prk, (byte) 0);
        }
    }

    static byte[] random(int size) {
        byte[] bytes = new byte[size];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    static String b64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    static byte[] unb64(String text) throws VaultException {
        return unb64(text, Integer.MAX_VALUE);
    }

    static byte[] unb64(String text, int max) throws VaultException {
        if (text == null) throw new VaultException("invalid", "Missing field.");
        byte[] out;
        try {
            out = Base64.getDecoder().decode(text.replaceAll("\\s", ""));
        } catch (IllegalArgumentException error) {
            throw new VaultException("invalid", "Invalid field.");
        }
        if (out.length > max) throw new VaultException("invalid", "Field too large.");
        return out;
    }

    static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int o = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, o, p.length);
            o += p.length;
        }
        return out;
    }

    static void wipe(byte[]... arrays) {
        for (byte[] a : arrays) if (a != null) Arrays.fill(a, (byte) 0);
    }
}
