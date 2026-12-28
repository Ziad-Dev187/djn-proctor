package com.ziad.djnproctor;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;

import java.io.File;
import java.io.FileNotFoundException;

/** Serves only the verified update APK from files/updates, read-only,
 *  per-URI grant. Nothing else in app storage is reachable. */
public class ShareProvider extends ContentProvider {
    @Override public boolean onCreate() { return true; }

    @Override public ParcelFileDescriptor openFile(Uri uri, String mode)
            throws FileNotFoundException {
        if (!"r".equals(mode)) throw new FileNotFoundException("read only");
        java.util.List<String> parts = uri.getPathSegments();
        if (parts.size() != 2 || !"updates".equals(parts.get(0))) {
            throw new FileNotFoundException("path");
        }
        String name = parts.get(1);
        if (name.contains("/") || name.contains("..")
                || !name.toLowerCase().endsWith(".apk")) {
            throw new FileNotFoundException("name");
        }
        File dir = new File(getContext().getFilesDir(), "updates");
        File f = new File(dir, name);
        try {
            String dirPath = dir.getCanonicalPath();
            if (!f.getCanonicalPath().startsWith(dirPath + File.separator)) {
                throw new FileNotFoundException("path");
            }
        } catch (java.io.IOException e) {
            throw new FileNotFoundException("path");
        }
        if (!f.isFile()) throw new FileNotFoundException("missing");
        // Serve only the exact file the install grant bound:
        // grant.txt names the APK and its SHA-256 with an
        // expiry inside the window a grant of ours can carry.
        // The descriptor opens first and the hash is computed
        // from a duplicate of that descriptor, so the bytes
        // verified are the bytes served: swapping the path
        // after the hash cannot change what the installer
        // reads. (An in-place write to the same inode after
        // this open remains conditional on local write access
        // to app storage.)
        ParcelFileDescriptor pfd;
        try {
            pfd = ParcelFileDescriptor.open(f,
                    ParcelFileDescriptor.MODE_READ_ONLY);
        } catch (java.io.IOException e) {
            throw new FileNotFoundException("missing");
        }
        try {
            File gf = new File(dir, "grant.txt");
            byte[] grantBytes;
            java.io.FileInputStream gin =
                    new java.io.FileInputStream(gf);
            try {
                grantBytes = Logic.readBounded(gin, 4096, -1);
            } finally { gin.close(); }
            String text = new String(grantBytes,
                    java.nio.charset.StandardCharsets.UTF_8).trim();
            String[] grantParts = text.split("\\|", -1);
            if (grantParts.length != 5) {
                throw new FileNotFoundException("grant");
            }
            long expiry = Long.parseLong(grantParts[1]);
            if (!Logic.grantExpiryValid(expiry,
                    System.currentTimeMillis(),
                    UpdateCheck.GRANT_MS)) {
                throw new FileNotFoundException("grant expired");
            }
            java.security.MessageDigest md =
                    java.security.MessageDigest
                            .getInstance("SHA-256");
            ParcelFileDescriptor dup = pfd.dup();
            java.io.FileInputStream in = new java.io.FileInputStream(
                    dup.getFileDescriptor());
            try {
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) > 0) {
                    md.update(buf, 0, n);
                }
            } finally { in.close(); }
            if (!Logic.installBindingMatches(grantParts[3], grantParts[4],
                    name, Logic.hexOf(md.digest()))) {
                throw new FileNotFoundException("binding");
            }
        } catch (FileNotFoundException e) {
            closeQuietly(pfd);
            throw e;
        } catch (Exception e) {
            closeQuietly(pfd);
            throw new FileNotFoundException("grant");
        }
        return pfd;
    }

    private static void closeQuietly(ParcelFileDescriptor pfd) {
        try { pfd.close(); } catch (Exception ignored) { }
    }

    @Override public String getType(Uri uri) {
        return "application/vnd.android.package-archive";
    }
    @Override public Cursor query(Uri uri, String[] p, String s, String[] a, String o) {
        return null;
    }
    @Override public Uri insert(Uri uri, ContentValues v) { return null; }
    @Override public int delete(Uri uri, String s, String[] a) { return 0; }
    @Override public int update(Uri uri, ContentValues v, String s, String[] a) { return 0; }
}
