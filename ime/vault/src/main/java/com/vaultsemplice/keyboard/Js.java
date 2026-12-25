package com.vaultsemplice.keyboard;

import org.json.JSONArray;
import org.json.JSONObject;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

/**
 * JSON written exactly like JavaScript's JSON.stringify (key order as given, same escaping), so the
 * headers that become AES-GCM associated data are byte-identical to those of the website's engine,
 * and helpers that read org.json values the same way on Android and on the JVM used by unit tests.
 */
final class Js {
    private static final DateTimeFormatter ISO = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    private Js() {}

    /** new Date().toISOString() */
    static String now() {
        return ISO.format(Instant.now());
    }

    static String iso(Instant instant) {
        return ISO.format(instant);
    }

    /** JSON.stringify(string): quotes, backslashes and control characters only; "/" stays as it is. */
    static String str(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder(s.length() + 2);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        hex(sb, c);
                    } else if (Character.isHighSurrogate(c)) {
                        if (i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
                            sb.append(c).append(s.charAt(i + 1));
                            i++;
                        } else {
                            hex(sb, c);
                        }
                    } else if (Character.isLowSurrogate(c)) {
                        hex(sb, c);
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.append('"').toString();
    }

    private static void hex(StringBuilder sb, char c) {
        String h = Integer.toHexString(c);
        sb.append("\\u");
        for (int pad = h.length(); pad < 4; pad++) sb.append('0');
        sb.append(h);
    }

    /** Raw JSON fragment, written as it is. */
    static final class Raw {
        final String json;

        Raw(String json) {
            this.json = json;
        }
    }

    /** JSON.stringify of a value read with org.json (numbers as JavaScript prints them). */
    static String value(Object v) {
        if (v == null || v == JSONObject.NULL) return "null";
        if (v instanceof Raw) return ((Raw) v).json;
        if (v instanceof String) return str((String) v);
        if (v instanceof Boolean) return v.toString();
        if (v instanceof Number) {
            double d = ((Number) v).doubleValue();
            if (d == Math.rint(d) && Math.abs(d) < 9.007199254740992E15) return Long.toString((long) d);
            return v.toString();
        }
        if (v instanceof JSONObject || v instanceof JSONArray) return v.toString();
        return str(v.toString());
    }

    /** {"k1":v1,"k2":v2,...} in the given order; values: String, Number, Boolean, null or Raw. */
    static String obj(Object... keyValues) {
        StringBuilder sb = new StringBuilder("{");
        for (int i = 0; i < keyValues.length; i += 2) {
            if (i > 0) sb.append(',');
            sb.append(str((String) keyValues[i])).append(':').append(value(keyValues[i + 1]));
        }
        return sb.append('}').toString();
    }

    /** JSON.stringify(object, null, 2) for flat objects whose values are plain or Raw compact objects. */
    static String pretty(Object... keyValues) {
        StringBuilder sb = new StringBuilder("{\n");
        for (int i = 0; i < keyValues.length; i += 2) {
            sb.append("  ").append(str((String) keyValues[i])).append(": ").append(value(keyValues[i + 1]));
            sb.append(i + 2 < keyValues.length ? ",\n" : "\n");
        }
        return sb.append('}').toString();
    }

    // ------------------------------------------------------------- reading

    /** new JSONObject(text) for text that came from a file: thousands of nested brackets are an invalid file, not a crash. */
    static JSONObject object(String text) throws org.json.JSONException {
        try {
            return new JSONObject(text);
        } catch (StackOverflowError tooDeep) {
            throw new org.json.JSONException("Too many nested values");
        }
    }

    static JSONObject parse(String text) throws VaultException {
        try {
            if (text != null && !text.isEmpty() && text.charAt(0) == '\uFEFF') text = text.substring(1);
            return object(text);
        } catch (Exception error) {
            throw new VaultException("invalid", "Not a valid vault file.");
        }
    }

    /** The string value of a field, or null if it is missing, null or not a string. */
    static String getStr(JSONObject o, String key) {
        if (o == null) return null;
        Object v = o.opt(key);
        return v instanceof String ? (String) v : null;
    }

    /** The integer value of a field, or null if it is missing or not a whole number. */
    static Long getLong(JSONObject o, String key) {
        if (o == null) return null;
        Object v = o.opt(key);
        if (!(v instanceof Number)) return null;
        double d = ((Number) v).doubleValue();
        if (d != Math.rint(d) || Math.abs(d) > 9.007199254740992E15) return null;
        return ((Number) v).longValue();
    }

    static Integer getInt(JSONObject o, String key) {
        Long v = getLong(o, key);
        return v == null || v < Integer.MIN_VALUE || v > Integer.MAX_VALUE ? null : (int) (long) v;
    }

    static int getInt(JSONObject o, String key, int fallback) {
        Integer v = getInt(o, key);
        return v == null ? fallback : v;
    }

    static boolean isNull(JSONObject o, String key) {
        return o == null || !o.has(key) || o.opt(key) == null || o.opt(key) == JSONObject.NULL;
    }

    /** Pulls the first {...} object out of pasted text (e-mail quoting, PDF copies). */
    static String extractJsonObject(String text) {
        if (text == null) return "";
        int s = text.indexOf('{');
        int e = text.lastIndexOf('}');
        return s >= 0 && e > s ? text.substring(s, e + 1) : text;
    }
}
