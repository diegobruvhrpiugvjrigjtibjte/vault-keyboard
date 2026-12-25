package com.vaultsemplice.keyboard;

import android.content.Context;
import android.util.AtomicFile;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.json.JSONArray;
import org.json.JSONObject;

/** Own key pairs and contacts, in the private storage of the app. Private keys stay encrypted with their password. */
final class People {
    /** A person: a post-quantum public key (pub), or a password both sides know (secret). */
    static final class Contact {
        String id = UUID.randomUUID().toString();
        String name = "";
        String pub = "";
        String secret = "";
        String keyId = "";

        boolean hasKey() {
            return !pub.isEmpty();
        }
    }

    static final class OwnKey {
        String keyId = "";
        String pub = "";
        String priv = "";
        String secret = "";
    }

    private static People sInstance;

    static synchronized People get(Context c) {
        if (sInstance == null) sInstance = new People(c.getApplicationContext());
        return sInstance;
    }

    private final AtomicFile file;
    final List<Contact> contacts = new ArrayList<>();
    final List<OwnKey> keys = new ArrayList<>();
    /** The file exists but could not be read: it is never overwritten with an empty list. */
    private boolean broken;

    private People(Context c) {
        File dir = new File(c.getFilesDir(), "vault");
        dir.mkdirs();
        file = new AtomicFile(new File(dir, "people.json"));
        if (!file.getBaseFile().exists()) return;
        try {
            JSONObject o = new JSONObject(new String(file.readFully(), StandardCharsets.UTF_8));
            JSONArray a = o.getJSONArray("contacts");
            for (int i = 0; i < a.length(); i++) {
                JSONObject x = a.getJSONObject(i);
                Contact k = new Contact();
                k.id = x.getString("id");
                k.name = x.getString("name");
                k.pub = x.optString("pub");
                k.secret = x.optString("secret");
                k.keyId = x.optString("keyId");
                contacts.add(k);
            }
            a = o.getJSONArray("keys");
            for (int i = 0; i < a.length(); i++) {
                JSONObject x = a.getJSONObject(i);
                OwnKey k = new OwnKey();
                k.keyId = x.getString("keyId");
                k.pub = x.optString("pub");
                k.priv = x.getString("priv");
                k.secret = x.optString("secret");
                keys.add(k);
            }
        } catch (Exception e) {
            broken = true;
        }
    }

    void save() throws Exception {
        JSONArray c = new JSONArray(), k = new JSONArray();
        for (Contact x : contacts) c.put(new JSONObject().put("id", x.id).put("name", x.name).put("pub", x.pub).put("secret", x.secret).put("keyId", x.keyId));
        for (OwnKey x : keys) k.put(new JSONObject().put("keyId", x.keyId).put("pub", x.pub).put("priv", x.priv).put("secret", x.secret));
        byte[] out = new JSONObject().put("version", 1).put("contacts", c).put("keys", k).toString().getBytes(StandardCharsets.UTF_8);
        if (broken) {
            File old = file.getBaseFile();
            if (!old.renameTo(new File(old.getParentFile(), "people.damaged." + System.currentTimeMillis()))) throw new java.io.IOException("cannot keep the old file");
            broken = false;
        }
        FileOutputStream s = file.startWrite();
        try {
            s.write(out);
            file.finishWrite(s);
        } catch (java.io.IOException e) {
            file.failWrite(s);
            throw e;
        }
    }

    Contact contact(String id) {
        for (Contact c : contacts) if (c.id.equals(id)) return c;
        return null;
    }

    Contact byKey(String keyId) {
        for (Contact c : contacts) if (!c.keyId.isEmpty() && c.keyId.equals(keyId)) return c;
        return null;
    }

    OwnKey own(String keyId) {
        for (OwnKey k : keys) if (k.keyId.equals(keyId)) return k;
        return null;
    }
}
