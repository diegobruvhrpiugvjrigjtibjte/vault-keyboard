package com.vaultsemplice.keyboard;

import android.content.ContentResolver;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.provider.OpenableColumns;
import android.webkit.MimeTypeMap;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.Locale;

/** A file read into memory: name, type, bytes. */
final class Source {
    final String name, mime;
    byte[] bytes;

    Source(String name, String mime, byte[] bytes) {
        this.name = Vaults.safeName(name);
        this.mime = mime == null || mime.isEmpty() ? "application/octet-stream" : mime;
        this.bytes = bytes;
    }

    boolean isImage() {
        return mime.startsWith("image/") && !mime.contains("svg");
    }

    boolean isText() {
        return mime.startsWith("text/plain") && bytes.length <= 400_000;
    }

    static VaultException unreadable() {
        return new VaultException("read", T.t("The file cannot be read. Try choosing it again.", "Il file non si può leggere. Prova a sceglierlo di nuovo."));
    }

    static Source read(Context c, Uri uri) throws VaultException {
        if (uri == null || !ContentResolver.SCHEME_CONTENT.equals(uri.getScheme())) throw unreadable();
        ContentResolver r = c.getContentResolver();
        String name = null;
        try (Cursor q = r.query(uri, new String[] {OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (q != null && q.moveToFirst()) name = q.getString(0);
        } catch (RuntimeException ignored) {
            // some apps do not answer this question: a name is made below
        }
        String mime = null;
        try {
            mime = r.getType(uri);
        } catch (RuntimeException ignored) {
            // unknown type
        }
        if (mime != null) mime = mime.toLowerCase(Locale.ROOT);
        if (name == null || name.trim().isEmpty()) {
            String ext = mime == null ? null : MimeTypeMap.getSingleton().getExtensionFromMimeType(mime);
            name = (mime != null && mime.startsWith("image/") ? T.t("image", "immagine") : "file") + (ext == null ? "" : "." + ext);
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (InputStream in = r.openInputStream(uri)) {
            if (in == null) throw unreadable();
            byte[] buf = new byte[65536];
            for (int n; (n = in.read(buf)) > 0; ) {
                if (out.size() + n > Vaults.MAX_FILE) throw new VaultException("read", T.t("The keyboard handles files up to 64 MB. For larger ones use the Vault Semplice app.", "La tastiera gestisce file fino a 64 MB. Per quelli più grandi usa l'app Vault Semplice."));
                out.write(buf, 0, n);
            }
        } catch (java.io.IOException | RuntimeException e) {
            throw unreadable();
        }
        return new Source(name, mime, out.toByteArray());
    }
}
