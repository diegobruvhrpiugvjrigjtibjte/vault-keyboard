package com.vaultsemplice.keyboard;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.Locale;
import java.util.UUID;

/**
 * Hands one file to another app: something the person chose to send or share (cache/out), or the empty
 * file the camera writes into (cache/shot). Not exported: only apps that get a one-time permission can
 * open a file.
 */
public final class OutProvider extends ContentProvider {
    static Uri uriFor(Context c, File f) {
        return new Uri.Builder().scheme("content").authority(c.getPackageName() + ".vault")
            .appendPath(f.getParentFile().getParentFile().getName()).appendPath(f.getParentFile().getName()).appendPath(f.getName()).build();
    }

    static File newFile(Context c, String area, String name) throws IOException {
        File dir = new File(new File(c.getCacheDir(), area), UUID.randomUUID().toString());
        if (!dir.mkdirs()) throw new IOException("cache");
        return new File(dir, name);
    }

    static Uri put(Context c, String name, byte[] bytes) throws IOException {
        File f = newFile(c, "out", name);
        try (FileOutputStream o = new FileOutputStream(f)) {
            o.write(bytes);
        }
        return uriFor(c, f);
    }

    /** Deletes what was handed out more than maxAge ago (0 = everything). */
    static void clean(Context c, long maxAge) {
        long limit = System.currentTimeMillis() - maxAge;
        for (String area : new String[] {"out", "shot"}) {
            File[] dirs = new File(c.getCacheDir(), area).listFiles();
            if (dirs == null) continue;
            for (File d : dirs) {
                if (maxAge > 0 && d.lastModified() > limit) continue;
                File[] files = d.listFiles();
                if (files != null) for (File f : files) f.delete();
                d.delete();
            }
        }
    }

    private File fileFor(Uri uri) throws FileNotFoundException {
        java.util.List<String> p = uri.getPathSegments();
        if (p.size() != 3 || !(p.get(0).equals("out") || p.get(0).equals("shot"))) throw new FileNotFoundException();
        for (String s : p) if (s.contains("/") || s.equals("..") || s.equals(".")) throw new FileNotFoundException();
        return new File(new File(new File(getContext().getCacheDir(), p.get(0)), p.get(1)), p.get(2));
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] args, String sort) {
        File f;
        try {
            f = fileFor(uri);
        } catch (FileNotFoundException e) {
            return null;
        }
        String[] cols = projection != null ? projection : new String[] {OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE};
        MatrixCursor c = new MatrixCursor(cols);
        Object[] row = new Object[cols.length];
        for (int i = 0; i < cols.length; i++) {
            if (OpenableColumns.DISPLAY_NAME.equals(cols[i])) row[i] = f.getName();
            else if (OpenableColumns.SIZE.equals(cols[i])) row[i] = f.length();
        }
        c.addRow(row);
        return c;
    }

    @Override
    public String getType(Uri uri) {
        String n = uri.getLastPathSegment() == null ? "" : uri.getLastPathSegment().toLowerCase(Locale.ROOT);
        int dot = n.lastIndexOf('.');
        String m = dot < 0 ? null : android.webkit.MimeTypeMap.getSingleton().getMimeTypeFromExtension(n.substring(dot + 1));
        return m == null ? "application/octet-stream" : m;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        File f = fileFor(uri);
        boolean write = mode.contains("w");
        if (write && !uri.getPathSegments().get(0).equals("shot")) throw new FileNotFoundException();
        return ParcelFileDescriptor.open(f, write ? ParcelFileDescriptor.MODE_READ_WRITE | ParcelFileDescriptor.MODE_CREATE | ParcelFileDescriptor.MODE_TRUNCATE : ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public Uri insert(Uri uri, ContentValues v) {
        return null;
    }

    @Override
    public int delete(Uri uri, String s, String[] a) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues v, String s, String[] a) {
        return 0;
    }
}
