package com.ziad.djnproctor;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.system.Os;
import android.system.OsConstants;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Encrypted local persistence.
 *
 *  The data document is AES-256-GCM encrypted with a random data key;
 *  that key is wrapped by an AES key that never leaves Android Keystore.
 *  Writes are atomic with one backup copy. A corrupt main file falls
 *  back to the backup and is quarantined; if both copies are corrupt
 *  they are quarantined untouched under dated names and the store opens
 *  read-only until the user explicitly imports a backup or starts
 *  fresh — the first save never overwrites the evidence.
 *
 *  Integrity anchor: the last event hash and event count also live in
 *  a separate Keystore-wrapped record, updated on every save and
 *  verified on open. Truncating the log tail or rolling the data file
 *  back is detected and reported; the anchor is not silently updated
 *  over a mismatch until the user acknowledges it.
 *
 *  The optional AI key lives in a separate wrapped file — never in the
 *  document, never in exports or backups. */
final class Store {
    private static final Object LOCK = Model.Doc.LOCK;
    private static Store instance;

    final Context ctx;
    Model.Doc doc;
    boolean recoveredFromBackup;
    long chainBrokenSeq = -1;
    /** Large logs verify off the calling thread; until that lands,
     *  no anchor is sealed over the unverified chain. */
    volatile boolean chainVerifying;
    private volatile long chainVerifyGeneration;
    boolean aiKeyOrphaned;
    String loadError;
    boolean readOnlyCorrupt;
    /** Data from a newer app version: read-only, never quarantined
     *  or overwritten, distinct from corruption. */
    boolean readOnlyUnsupported;
    String unsupportedDetail;
    /** Quarantine could not move a corrupt file; it still sits at
     *  its original path and must not be overwritten. */
    boolean quarantineFailed;
    private final java.util.Set<String> quarantineTargets =
            new java.util.LinkedHashSet<String>();
    /** Main file committed but the anchor rewrite failed; the anchor
     *  names a prefix of the chain and is retried on next save/load. */
    boolean anchorStale;
    boolean durabilityWarning;
    boolean anchorMismatch;
    /** Genesis anchor over a non-empty document: a gate, not a
     *  banner. Normal screens and session starts wait for the
     *  user's acknowledgement or an import. */
    boolean anchorGate;
    String anchorProblem;
    boolean lastSaveFailed;
    boolean docTooLarge;
    boolean keystoreKeyMissing;
    /** Stranded pending export with no data files and no wrap
     *  alias: undecryptable, so recovery import must not be
     *  blocked by it; the import choice quarantines it. */
    boolean pendingExportUndecryptable;
    boolean keystoreInvalidated;
    boolean keystoreTransient;
    private SecretKey cachedWrapKey;
    private long aiKeyCacheStamp = -1;
    private boolean aiKeyCacheBound;
    static final class KeystoreTransientException extends Exception {
        KeystoreTransientException(Throwable cause) { super(cause); }
    }
    static final class KeystoreInvalidatedException extends Exception {
        KeystoreInvalidatedException(Throwable cause) { super(cause); }
    }
    private long mainKnownSize = -1;
    private long mainKnownMtime = -1;
    private String mainKnownHash;
    private String lastReadHash;
    final List<String> quarantinedFiles = new ArrayList<String>();
    private String lastQuarantinedName;
    /** Tombstone write/read failure waiting to be recorded as an
     *  integrity event on the next successful save. */
    private boolean prefixAnchorPending;
    private long prefixAnchorGeneration;
    private boolean tombstoneFailurePending;
    private String tombstoneFailureSessionId;
    /** The tombstone failure could not be recorded (event cap):
     *  the file is kept and this warning stays visible until a
     *  log line lands or the user chooses import/start-fresh. */
    boolean tombstoneFailureUnrecorded;
    static Object docLock() { return LOCK; }

    private Store(Context ctx) {
        this.ctx = ctx.getApplicationContext();
        load();
    }

    static Store get(Context ctx) {
        synchronized (LOCK) {
            if (instance == null) instance = new Store(ctx);
            return instance;
        }
    }

    void reload() {
        synchronized (LOCK) { load(); }
    }

    private File mainFile() { return new File(ctx.getFilesDir(), "data.bin"); }
    private File bakFile() { return new File(ctx.getFilesDir(), "data.bin.bak"); }
    private File anchorFile() { return new File(ctx.getFilesDir(), "anchor.bin"); }
    private File aiFile() { return new File(ctx.getFilesDir(), "ai.bin"); }
    private File preImportFile() {
        return new File(ctx.getFilesDir(), "pre-import.bin");
    }
    private File pendingStateFile() {
        return new File(ctx.getFilesDir(), "pending-state.bin");
    }
    /** Every Keystore-wrapped file: losing the wrap key strands
     *  all of them, and explicit recovery quarantines all of
     *  them before a new key is minted. */
    private File precommitJournalFile() {
        return new File(ctx.getFilesDir(),
                "pending-precommit.journal");
    }
    private File[] wrappedFiles() {
        java.util.List<File> out = new ArrayList<File>(
                java.util.Arrays.asList(mainFile(), bakFile(),
                        anchorFile(), aiFile(), pendingStateFile(),
                        preImportFile(),
                        new File(ctx.getFilesDir(),
                                "pending-export.bin"),
                        new File(ctx.getFilesDir(),
                                "pending-export.meta"),
                        precommitJournalFile()));
        File[] files = ctx.getFilesDir().listFiles();
        if (files != null) {
            for (File f : files) {
                if (Logic.isLivePrecommitName(f.getName())) {
                    out.add(f);
                }
            }
        }
        return out.toArray(new File[0]);
    }
    private boolean anyWrappedFileExists() {
        for (File f : wrappedFiles()) if (f.exists()) return true;
        return false;
    }
    private boolean dataWrappedFileExists() {
        return mainFile().exists() || bakFile().exists()
                || anchorFile().exists() || pendingStateFile().exists()
                || preImportFile().exists();
    }
    boolean clearPendingExportFiles() {
        synchronized (LOCK) {
            boolean ok = true;
            File[] files = ctx.getFilesDir().listFiles();
            if (files == null) return false;
            for (File f : files) {
                String n = f.getName();
                if (n.equals("pending-export.bin")
                        || n.equals("pending-export.meta")
                        || (n.startsWith("pending-export.")
                            && n.endsWith(".tmp"))) {
                    if (f.exists() && (!f.delete() || f.exists())) {
                        ok = false;
                    }
                }
            }
            if (!syncDir(ctx.getFilesDir())) ok = false;
            if (!ok) durabilityWarning = true;
            return ok;
        }
    }
    /** Pending files moved aside before an import/start-fresh
     *  commit, so a kill between the document save and the
     *  pending clear can never revive a pending export (or
     *  pending state) from the replaced document. Returns
     *  {original, aside} pairs, or null when a move failed
     *  and everything was put back: the commit then refuses
     *  untouched instead of racing the pending file. */
    private String mainFileHashOrAbsent() {
        if (!mainFile().exists()) return "absent";
        try {
            java.security.MessageDigest md =
                    java.security.MessageDigest.getInstance("SHA-256");
            FileInputStream in = new FileInputStream(mainFile());
            try {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) >= 0) {
                    if (n > 0) md.update(buf, 0, n);
                }
            } finally { in.close(); }
            return Logic.hexOf(md.digest());
        } catch (Throwable e) {
            return "unreadable";
        }
    }
    private boolean writePrecommitJournalLocked(String state,
            String mainHash, java.util.List<File[]> pairs) {
        StringBuilder b = new StringBuilder();
        b.append(state).append('\n').append(mainHash).append('\n');
        for (File[] pair : pairs) {
            b.append(pair[0].getName()).append('\t')
                    .append(pair[1].getName()).append('\n');
        }
        File tmp = uniqueTmp("pending-precommit.journal");
        try {
            writeAtomic(tmp, b.toString().getBytes(
                    StandardCharsets.UTF_8));
            if (!tmp.renameTo(precommitJournalFile())) {
                copyAtomic(tmp, precommitJournalFile());
                if (!tmp.delete() && tmp.exists()) return false;
            }
            return syncDir(ctx.getFilesDir());
        } catch (Throwable e) {
            tmp.delete();
            return false;
        }
    }
    private boolean deletePrecommitJournalLocked() {
        File f = precommitJournalFile();
        if (f.exists() && (!f.delete() || f.exists())) {
            durabilityWarning = true;
            return false;
        }
        if (!syncDir(ctx.getFilesDir())) {
            durabilityWarning = true;
            return false;
        }
        return true;
    }
    private boolean validPrecommitPair(String original,
            String aside) {
        boolean originalOk = "pending-export.bin".equals(original)
                || "pending-export.meta".equals(original)
                || "pending-state.bin".equals(original)
                || (original.startsWith("pending-export.")
                        && original.endsWith(".tmp")
                        && original.indexOf('/') < 0);
        return originalOk && aside != null
                && Logic.isLivePrecommitName(aside)
                && aside.startsWith(original + ".precommit-")
                && aside.indexOf('/') < 0
                && aside.indexOf('\\') < 0;
    }
    /** Kill-before-commit recovery at load: the journal names
     *  the main-file hash before the move. Same hash (or same
     *  absence) means the replacement never committed, so the
     *  pending export/tombstone go back to their paths; a
     *  different main file, or a committed journal, means the
     *  replacement landed and the aside copies are swept.
     *  Every rename/delete is verified. */
    private void recoverPrecommitLocked() {
        File journal = precommitJournalFile();
        java.util.List<File[]> pairs =
                new ArrayList<File[]>();
        String state = null;
        String mainHash = null;
        if (journal.exists()) {
            try {
                String text = new String(readAll(journal),
                        StandardCharsets.UTF_8);
                String[] lines = text.split("\n", -1);
                if (lines.length < 2) throw new IllegalStateException(
                        "precommit journal");
                state = lines[0];
                mainHash = lines[1];
                for (int i = 2; i < lines.length; i++) {
                    if (lines[i].isEmpty()) continue;
                    String[] parts = lines[i].split("\t", -1);
                    if (parts.length != 2 || !validPrecommitPair(
                            parts[0], parts[1])) {
                        throw new IllegalStateException(
                                "precommit journal pair");
                    }
                    pairs.add(new File[]{
                            new File(ctx.getFilesDir(), parts[0]),
                            new File(ctx.getFilesDir(), parts[1])});
                }
            } catch (Throwable e) {
                // A corrupt/unreadable journal is a hard gate,
                // like any other corruption: the aside files
                // stay exactly where they are, neither revived
                // nor deleted, until the user explicitly
                // chooses import or start-fresh (which
                // quarantines journal and asides together).
                readOnlyCorrupt = true;
                loadError = "precommit_journal_corrupt";
                return;
            }
        } else {
            File[] files = ctx.getFilesDir().listFiles();
            if (files == null) {
                durabilityWarning = true;
                return;
            }
            for (File f : files) {
                String name = f.getName();
                if (!Logic.isLivePrecommitName(name)) continue;
                int at = name.indexOf(".precommit-");
                if (at <= 0) continue;
                String original = name.substring(0, at);
                if (validPrecommitPair(original, name)) {
                    pairs.add(new File[]{
                            new File(ctx.getFilesDir(), original), f});
                }
            }
            if (pairs.isEmpty()) return;
            state = "prepared";
            mainHash = mainFileHashOrAbsent();
        }
        boolean committed = "committed".equals(state)
                || (mainHash != null
                        && !mainHash.equals(
                                mainFileHashOrAbsent()));
        boolean ok = true;
        for (File[] pair : pairs) {
            if (!pair[1].exists()) continue;
            if (committed || pair[0].exists()) {
                if (!pair[1].delete() || pair[1].exists()) {
                    ok = false;
                }
            } else if (!pair[1].renameTo(pair[0])
                    || pair[1].exists() || !pair[0].exists()) {
                ok = false;
            }
        }
        if (!syncDir(ctx.getFilesDir())) ok = false;
        if (!ok) {
            durabilityWarning = true;
            return;
        }
        deletePrecommitJournalLocked();
    }
    private java.util.List<File[]> movePendingAsideLocked() {
        java.util.List<File[]> pairs =
                new java.util.ArrayList<File[]>();
        File[] files = ctx.getFilesDir().listFiles();
        if (files == null) return null;
        for (File f : files) {
            String n = f.getName();
            if (!n.equals("pending-export.bin")
                    && !n.equals("pending-export.meta")
                    && !n.equals("pending-state.bin")
                    && !(n.startsWith("pending-export.")
                        && n.endsWith(".tmp"))) continue;
            File aside = new File(ctx.getFilesDir(), n
                    + ".precommit-"
                    + Long.toHexString(System.nanoTime()) + "-"
                    + Integer.toHexString(
                            new SecureRandom().nextInt()));
            pairs.add(new File[]{f, aside});
        }
        if (pairs.isEmpty()) return pairs;
        if (!writePrecommitJournalLocked("prepared",
                mainFileHashOrAbsent(), pairs)) {
            return null;
        }
        for (File[] pair : pairs) {
            if (!pair[0].renameTo(pair[1]) || pair[0].exists()
                    || !pair[1].exists()) {
                restorePendingAsideLocked(pairs);
                return null;
            }
        }
        if (!syncDir(ctx.getFilesDir())) {
            durabilityWarning = true;
            restorePendingAsideLocked(pairs);
            return null;
        }
        return pairs;
    }
    private boolean restorePendingAsideLocked(
            java.util.List<File[]> pairs) {
        boolean ok = true;
        for (File[] pair : pairs) {
            if (pair[1].exists() && !pair[0].exists()) {
                if (!pair[1].renameTo(pair[0])
                        || pair[1].exists()
                        || !pair[0].exists()) {
                    ok = false;
                }
            } else if (pair[1].exists() && pair[0].exists()) {
                ok = false;
            }
        }
        if (!syncDir(ctx.getFilesDir())) ok = false;
        if (!ok) {
            durabilityWarning = true;
            return false;
        }
        return deletePrecommitJournalLocked();
    }
    private void discardPendingAsideLocked(
            java.util.List<File[]> pairs) {
        if (!pairs.isEmpty()) {
            // Mark committed first: a kill during the sweep
            // must never revive the replaced document's pending.
            writePrecommitJournalLocked("committed",
                    mainFileHashOrAbsent(), pairs);
        }
        boolean ok = true;
        for (File[] pair : pairs) {
            if (pair[1].exists()
                    && (!pair[1].delete() || pair[1].exists())) {
                ok = false;
            }
        }
        if (!syncDir(ctx.getFilesDir())) ok = false;
        if (!ok) {
            durabilityWarning = true;
            return;
        }
        deletePrecommitJournalLocked();
    }
    /** Explicit recovery from a lost Keystore key, only on the
     *  user's import / start-fresh choice: every wrapped file is
     *  quarantined untouched first; only when none remains at
     *  its path may a new key be minted. A partial quarantine
     *  aborts with the evidence exactly where it was. */
    private boolean recoverKeystoreLossLocked() {
        if (!keystoreKeyMissing) return true;
        for (File f : wrappedFiles()) {
            if (f.exists()) quarantine(f);
            if (f.exists()) return false;
        }
        if (quarantineFailed) return false;
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias("djnproctor_wrap")) {
                ks.deleteEntry("djnproctor_wrap");
            }
        } catch (Throwable e) {
            keystoreTransient = true;
            return false;
        }
        keystoreKeyMissing = false;
        pendingExportUndecryptable = false;
        keystoreInvalidated = false;
        cachedWrapKey = null;
        aiKeyCacheStamp = -1;
        return true;
    }
    private void recomputeAiOrphan() {
        // The orphan flag is derived from disk on every load, so
        // it survives a restart: a key file with no live provider
        // link (or an unreadable/unbound record) stays visible
        // and deletable instead of vanishing from Settings.
        boolean present = aiKeyPresent();
        boolean linked = doc != null
                && doc.settings.aiProvider != null && hasAiKey();
        aiKeyOrphaned = present && !linked;
    }
    /** Event count at the last successful save/load, so a
     *  tombstone carries exactly the unsaved event tail. */
    long savedEventCount = -1;

    private static final class Anchor {
        long eventCount;
        String lastHash;
    }

    private void load() {
        // A reload never replaces a live in-memory document
        // until the full load succeeds: every failure path
        // below keeps the previous document.
        Model.Doc previousDoc = doc;
        // Every load invalidates any verification still running
        // over the previous document, whichever path it takes.
        chainVerifyGeneration++;
        chainVerifying = false;
        recoveredFromBackup = false;
        docTooLarge = false;
        keystoreKeyMissing = false;
        pendingExportUndecryptable = false;
        keystoreInvalidated = false;
        cachedWrapKey = null;
        keystoreTransient = false;
        loadError = null;
        readOnlyCorrupt = false;
        readOnlyUnsupported = false;
        unsupportedDetail = null;
        quarantineFailed = false;
        quarantineTargets.clear();
        anchorStale = false;
        durabilityWarning = false;
        anchorMismatch = false;
        anchorGate = false;
        anchorProblem = null;
        quarantinedFiles.clear();
        refreshQuarantineList(false);
        recoverPrecommitLocked();
        if ("precommit_journal_corrupt".equals(loadError)) {
            doc = Logic.docAfterFailedLoad(previousDoc, freshDoc());
            chainBrokenSeq = -1;
            recomputeAiOrphan();
            applyLanguage();
            return;
        }
        // Stale temp files from a killed process never linger; a
        // scan or delete failure is reported, never silent.
        try {
            File[] files = ctx.getFilesDir().listFiles();
            if (files == null) {
                durabilityWarning = true;
            } else {
                for (File f : files) {
                    if (Logic.isSweepableTmp(f.getName())
                            && !f.delete()) {
                        durabilityWarning = true;
                    }
                }
            }
        } catch (Throwable e) {
            durabilityWarning = true;
        }

        boolean mainExists = mainFile().exists();
        boolean bakExists = bakFile().exists();
        // Keystore diagnosis: wrapped files exist but the wrapping
        // key is gone. That is not corruption and a fresh key must
        // never be minted over the evidence.
        boolean pendingExportExists =
                new File(ctx.getFilesDir(), "pending-export.bin").exists()
                || new File(ctx.getFilesDir(),
                        "pending-export.meta").exists();
        boolean aiExists = aiFile().exists();
        Boolean wrapAlias = dataWrappedFileExists()
                || pendingExportExists || aiExists
                ? wrapAliasExists() : Boolean.TRUE;
        if (!dataWrappedFileExists()
                && (pendingExportExists || aiExists)
                && wrapAlias == null) {
            doc = Logic.docAfterFailedLoad(previousDoc, freshDoc());
            keystoreTransient = true;
            readOnlyCorrupt = true;
            loadError = "keystore_transient";
            chainBrokenSeq = -1;
            recomputeAiOrphan();
            applyLanguage();
            return;
        }
        if (!dataWrappedFileExists()
                && (pendingExportExists || aiExists)
                && !wrapAlias.booleanValue()) {
            // Stranded pending/AI alone: never auto-recover or
            // mint over it at open. The explicit import /
            // start-fresh choice quarantines it first.
            pendingExportUndecryptable = pendingExportExists;
            keystoreKeyMissing = true;
            doc = Logic.docAfterFailedLoad(previousDoc, freshDoc());
            readOnlyCorrupt = true;
            loadError = "keystore_key_missing";
            chainBrokenSeq = -1;
            recomputeAiOrphan();
            applyLanguage();
            return;
        }
        if (dataWrappedFileExists() && wrapAlias == null) {
            doc = Logic.docAfterFailedLoad(previousDoc, freshDoc());
            keystoreTransient = true;
            readOnlyCorrupt = true;
            loadError = "keystore_transient";
            chainBrokenSeq = -1;
            recomputeAiOrphan();
            applyLanguage();
            return;
        }
        if (dataWrappedFileExists() && !wrapAlias.booleanValue()) {
            doc = Logic.docAfterFailedLoad(previousDoc, freshDoc());
            keystoreKeyMissing = true;
            readOnlyCorrupt = true;
            loadError = "keystore_key_missing";
            chainBrokenSeq = -1;
            recomputeAiOrphan();
            applyLanguage();
            return;
        }
        Model.Doc loaded = null;
        boolean mainBad = false;
        String unsupported = null;
        if (mainExists) {
            try { loaded = loadFileDoc(mainFile()); }
            catch (KeystoreInvalidatedException e) {
                doc = Logic.docAfterFailedLoad(previousDoc, freshDoc());
                keystoreKeyMissing = true;
                keystoreInvalidated = true;
                readOnlyCorrupt = true;
                loadError = "keystore_invalidated";
                chainBrokenSeq = -1;
                recomputeAiOrphan();
                applyLanguage();
                return;
            } catch (KeystoreTransientException e) {
                doc = Logic.docAfterFailedLoad(previousDoc, freshDoc());
                keystoreTransient = true;
                readOnlyCorrupt = true;
                loadError = "keystore_transient";
                chainBrokenSeq = -1;
                recomputeAiOrphan();
                applyLanguage();
                return;
            } catch (Model.UnsupportedVersionException e) {
                unsupported = e.getMessage();
            } catch (Throwable e) { mainBad = true; }
        }
        if (loaded == null && unsupported == null && bakExists) {
            try {
                loaded = loadFileDoc(bakFile());
                recoveredFromBackup = true;
                loadError = "main_corrupt_recovered";
            } catch (KeystoreInvalidatedException e) {
                doc = Logic.docAfterFailedLoad(previousDoc, freshDoc());
                keystoreKeyMissing = true;
                keystoreInvalidated = true;
                readOnlyCorrupt = true;
                loadError = "keystore_invalidated";
                chainBrokenSeq = -1;
                recomputeAiOrphan();
                applyLanguage();
                return;
            } catch (KeystoreTransientException e) {
                doc = Logic.docAfterFailedLoad(previousDoc, freshDoc());
                keystoreTransient = true;
                readOnlyCorrupt = true;
                loadError = "keystore_transient";
                chainBrokenSeq = -1;
                recomputeAiOrphan();
                applyLanguage();
                return;
            } catch (Model.UnsupportedVersionException e) {
                unsupported = e.getMessage();
            } catch (Throwable e) {
                // both copies unreadable; handled below
            }
        }
        if (unsupported != null) {
            // Newer data: leave every file exactly where it is. The
            // backup is not silently substituted and nothing is
            // quarantined or overwritten; updating the app is the fix.
            doc = Logic.docAfterFailedLoad(previousDoc, freshDoc());
            readOnlyUnsupported = true;
            unsupportedDetail = unsupported;
            loadError = "unsupported_version";
            chainBrokenSeq = -1;
            applyLanguage();
            return;
        }
        // A healthy main file is never second-guessed by parsing the
        // backup: .bak is only read when the main copy failed.
        if (loaded != null && mainBad) {
            quarantine(mainFile());
        }

        Anchor anchor = null;
        boolean anchorExists = anchorFile().exists();
        boolean anchorBad = false;
        if (anchorExists) {
            try { anchor = readAnchor(); }
            catch (Model.UnsupportedVersionException e) {
                doc = previousDoc != null ? previousDoc
                        : loaded != null ? loaded : freshDoc();
                if (doc.templates.isEmpty()) {
                    doc.templates.addAll(Model.builtinTemplates());
                }
                readOnlyUnsupported = true;
                unsupportedDetail = e.getMessage();
                loadError = "unsupported_version";
                chainBrokenSeq = Logic.verifyChain(doc.events);
                applyLanguage();
                return;
            } catch (KeystoreInvalidatedException e) {
                keystoreKeyMissing = true;
                keystoreInvalidated = true;
                durabilityWarning = true;
                anchorBad = true;
                anchorProblem = "keystore_invalidated";
                if (loaded == null) {
                    readOnlyCorrupt = true;
                    loadError = "keystore_invalidated";
                }
            } catch (KeystoreTransientException e) {
                keystoreTransient = true;
                durabilityWarning = true;
                anchorBad = true;
                anchorProblem = "keystore";
            } catch (Throwable e) {
                anchorBad = true;
                quarantine(anchorFile());
            }
        }

        if (loaded == null) {
            doc = Logic.docAfterFailedLoad(previousDoc, freshDoc());
            if (mainExists || bakExists) {
                if (mainFile().exists()) quarantine(mainFile());
                if (bakFile().exists()) quarantine(bakFile());
                readOnlyCorrupt = true;
                loadError = "both_corrupt";
            } else if (anchorBad) {
                readOnlyCorrupt = true;
                loadError = "anchor_corrupt";
                anchorMismatch = true;
                anchorProblem = "corrupt";
            } else if (anchor != null && anchor.eventCount > 0) {
                // Data files vanished but the anchor remembers events:
                // a rollback/deletion, reported, not silently restarted.
                readOnlyCorrupt = true;
                loadError = "missing_with_anchor";
                anchorMismatch = true;
                anchorProblem = "mismatch";
            } else {
                saveLocked();
            }
        } else {
            doc = loaded;
            if (recoveredFromBackup) {
                mainKnownSize = -1;
                mainKnownMtime = -1;
                mainKnownHash = null;
            } else {
                rememberMain(lastReadHash);
            }
            if (doc.templates.isEmpty()) doc.templates.addAll(Model.builtinTemplates());
            if (anchorBad) {
                anchorMismatch = true;
                anchorProblem = "corrupt";
            } else if (!anchorExists) {
                anchorMismatch = true;
                anchorProblem = "missing";
            } else {
                String status = Logic.anchorStatus(doc, anchor.eventCount,
                        anchor.lastHash);
                // The chain is checked before any prefix anchor is
                // rewritten: sealing first would bless a broken log.
                chainBrokenSeq = verifyChainNowOrLater();
                if (chainBrokenSeq >= 0) {
                    anchorMismatch = true;
                    anchorProblem = "mismatch";
                } else if ("prefix".equals(status) && !chainVerifying) {
                    // Crash between writing the data file and rewriting
                    // the anchor: the anchor names an earlier point of
                    // this exact chain. Accept it and rewrite the anchor
                    // instead of freezing on a false mismatch forever.
                    try {
                        writeAnchor();
                        anchorStale = false;
                        prefixAnchorPending = false;
                    } catch (Exception e) {
                        anchorStale = true;
                        anchorProblem = "prefix";
                        prefixAnchorPending = true;
                        prefixAnchorGeneration = chainVerifyGeneration;
                    }
                } else if ("prefix".equals(status)) {
                    // Verification still running: rewrite is deferred
                    // to the next save after it lands, not a mismatch.
                    anchorStale = true;
                    anchorProblem = "prefix";
                    prefixAnchorPending = true;
                    prefixAnchorGeneration = chainVerifyGeneration;
                } else if (!"match".equals(status)) {
                    anchorMismatch = true;
                    if (anchor.eventCount == 0
                            && !doc.events.isEmpty()) {
                        anchorProblem = "genesis";
                        anchorGate = true;
                    } else {
                        anchorProblem = "mismatch";
                    }
                }
            }
        }
        if (loaded == null || anchorBad || !anchorExists) {
            chainBrokenSeq = verifyChainNowOrLater();
        }
        savedEventCount = doc.events.size();
        // A close/decision tombstone from a killed process applies
        // over the loaded document before anything can revive the
        // session; it clears only after a successful save.
        if (!readOnlyCorrupt && !readOnlyUnsupported
                && pendingStateFile().exists()) {
            try {
                String json = new String(
                        unwrap(readAll(pendingStateFile())),
                        StandardCharsets.UTF_8);
                int pendingResult =
                        Logic.applyPendingStateResult(doc, json);
                if (pendingResult == 3) {
                    // Base ahead of a rolled-back .bak: keep the
                    // tombstone, gate the revived live session
                    // behind explicit import/start-fresh.
                    readOnlyCorrupt = true;
                    loadError = "tombstone_base_ahead";
                    durabilityWarning = true;
                } else if (pendingResult == 2) {
                    // Superseded by newer work or another document:
                    // purge quietly, never record a false failure.
                    clearPendingState();
                } else if (pendingResult >= 0) {
                    chainBrokenSeq = Logic.verifyChain(doc.events);
                    if (saveLocked()) clearPendingState();
                } else {
                    // Corrupt/stale tombstone: record the failure
                    // once, and only after that save succeeds is
                    // the file purged, so it never re-records.
                    tombstoneFailurePending = true;
                    tombstoneFailureSessionId = null;
                    if (saveLocked() && !tombstoneFailurePending) {
                        purgePendingState();
                    }
                }
            } catch (KeystoreInvalidatedException ignored) {
                keystoreKeyMissing = true;
                keystoreInvalidated = true;
                readOnlyCorrupt = true;
                loadError = "keystore_invalidated";
            } catch (KeystoreTransientException ignored) {
                // Keep the tombstone for a later load; a transient
                // Keystore failure is not corruption evidence.
                keystoreTransient = true;
                durabilityWarning = true;
            } catch (Throwable ignored) {
                // Unreadable tombstone: same one-shot recording.
                // It is quarantined (evidence kept) only after the
                // failure event is safely saved; a failed save
                // keeps the file for the next load instead of
                // claiming a record that never landed.
                tombstoneFailurePending = true;
                tombstoneFailureSessionId = null;
                if (saveLocked() && !tombstoneFailurePending) {
                    purgePendingState();
                }
            }
        }
        // The pre-import fallback expires after 30 days on a
        // healthy load; in read-only corrupt state it is evidence
        // and is never deleted here.
        if (!readOnlyCorrupt && !readOnlyUnsupported
                && preImportFile().exists()
                && Logic.staleFileExpired(
                        preImportFile().lastModified(),
                        System.currentTimeMillis(),
                        30L * Logic.DAY)) {
            if (!preImportFile().delete()
                    || preImportFile().exists()) {
                durabilityWarning = true;
            } else {
                syncDir(ctx.getFilesDir());
            }
        }
        recomputeAiOrphan();
        applyLanguage();
    }
    /** After the tombstone failure is recorded and saved, move
     *  the unreadable file to quarantine (or delete it when the
     *  move is impossible) so the next load cannot record the
     *  same failure again. */
    private void purgePendingState() {
        File f = pendingStateFile();
        if (!f.exists()) return;
        quarantine(f);
        if (f.exists() && !clearPendingState()) {
            durabilityWarning = true;
        }
    }
    /** Writes and syncs the close/decision tombstone. False on
     *  disk failure: the caller still lets the user leave. */
    boolean writePendingState(Model.Session session,
                              Model.ExitRequest exit) {
        synchronized (LOCK) {
            try {
                String json = Logic.pendingStateJson(doc, session, exit,
                        savedEventCount < 0 ? doc.events.size()
                                : savedEventCount);
                byte[] wrapped = wrap(json.getBytes(StandardCharsets.UTF_8));
                File tmp = uniqueTmp("pending-state.bin");
                writeAtomic(tmp, wrapped);
                if (!tmp.renameTo(pendingStateFile())) {
                    copyAtomic(tmp, pendingStateFile());
                    tmp.delete();
                }
                syncDir(ctx.getFilesDir());
                return true;
            } catch (Throwable e) {
                // Never block leaving; the failure itself is
                // recorded as an integrity event on the next save.
                tombstoneFailurePending = true;
                tombstoneFailureSessionId =
                        session == null ? null : session.id;
                return false;
            }
        }
    }
    boolean clearPendingState() {
        synchronized (LOCK) {
            File f = pendingStateFile();
            if (!f.exists()) return true;
            if (!f.delete() || f.exists()) {
                durabilityWarning = true;
                return false;
            }
            if (!syncDir(ctx.getFilesDir())) {
                durabilityWarning = true;
                return false;
            }
            return true;
        }
    }
    /** Quarantine display/cap: list every .corrupt- file on disk
     *  (newest first); when pruning, keep only the newest cap and
     *  report any delete failure instead of swallowing it. */
    void refreshQuarantineList(boolean prune) {
        try {
            File[] files = ctx.getFilesDir().listFiles();
            if (files == null) {
                durabilityWarning = true;
                return;
            }
            List<File> found = new ArrayList<File>();
            for (File f : files) {
                if (f.isFile() && f.getName().contains(".corrupt-")) {
                    found.add(f);
                }
            }
            if (prune && found.size() > Logic.MAX_QUARANTINE_FILES) {
                List<String> names = new ArrayList<String>();
                List<Long> modified = new ArrayList<Long>();
                for (File f : found) {
                    names.add(f.getName());
                    modified.add(f.lastModified());
                }
                for (String name : Logic.quarantinePruneNames(names,
                        modified, Logic.MAX_QUARANTINE_FILES,
                        System.currentTimeMillis(),
                        lastQuarantinedName)) {
                    File old = new File(ctx.getFilesDir(), name);
                    if (old.exists() && !old.delete()) {
                        durabilityWarning = true;
                    }
                }
                found.clear();
                File[] again = ctx.getFilesDir().listFiles();
                if (again != null) {
                    for (File f : again) {
                        if (f.isFile()
                                && f.getName().contains(".corrupt-")) {
                            found.add(f);
                        }
                    }
                }
                if (!syncDir(ctx.getFilesDir())) {
                    durabilityWarning = true;
                }
            }
            java.util.Collections.sort(found,
                    new java.util.Comparator<File>() {
                @Override public int compare(File a, File b) {
                    // The last quarantined file leads the list
                    // even when a corrected clock makes its
                    // stamp read older than future-stamped
                    // predecessors.
                    boolean pa = a.getName().equals(
                            lastQuarantinedName);
                    boolean pb = b.getName().equals(
                            lastQuarantinedName);
                    if (pa != pb) return pa ? -1 : 1;
                    long nowMs = System.currentTimeMillis();
                    int c = Long.compare(
                            Logic.quarantineEffectiveKey(b.getName(),
                                    b.lastModified(), nowMs),
                            Logic.quarantineEffectiveKey(a.getName(),
                                    a.lastModified(), nowMs));
                    if (c != 0) return c;
                    c = Long.compare(
                            Logic.quarantineSuffixKey(b.getName()),
                            Logic.quarantineSuffixKey(a.getName()));
                    return c != 0 ? c
                            : b.getName().compareTo(a.getName());
                }
            });
            quarantinedFiles.clear();
            for (File f : found) quarantinedFiles.add(f.getName());
        } catch (Throwable e) {
            durabilityWarning = true;
        }
    }

    /** Synchronous for ordinary logs; a large log (over 5,000
     *  events) verifies on a background thread over a snapshot, so
     *  opening the app never stalls on 100,000 hashes. While
     *  chainVerifying stands, saves write the document but never
     *  seal the anchor, and acknowledgement is refused. */
    private long verifyChainNowOrLater() {
        final java.util.List<Model.Event> snapshot =
                new ArrayList<Model.Event>(doc.events.size());
        for (Model.Event e : doc.events) {
            Model.Event copy = new Model.Event();
            copy.seq = e.seq; copy.at = e.at; copy.type = e.type;
            copy.sessionId = e.sessionId; copy.detail = e.detail;
            copy.prevHash = e.prevHash; copy.hash = e.hash;
            snapshot.add(copy);
        }
        if (snapshot.size() <= 5000) {
            chainVerifyGeneration++;
            chainVerifying = false;
            return Logic.verifyChain(snapshot);
        }
        chainVerifying = true;
        final long generation = ++chainVerifyGeneration;
        Thread t = new Thread(new Runnable() {
            @Override public void run() {
                long broken = Logic.verifyChain(snapshot);
                synchronized (LOCK) {
                    if (generation != chainVerifyGeneration) return;
                    chainVerifying = false;
                    chainBrokenSeq = broken;
                    if (broken >= 0) {
                        anchorMismatch = true;
                        anchorProblem = "mismatch";
                        prefixAnchorPending = false;
                    } else if (prefixAnchorPending
                            && prefixAnchorGeneration == generation
                            && !anchorMismatch && !readOnlyCorrupt
                            && !readOnlyUnsupported) {
                        try {
                            writeAnchor();
                            anchorStale = false;
                            anchorProblem = null;
                            prefixAnchorPending = false;
                        } catch (Throwable e) {
                            anchorStale = true;
                            anchorProblem = "prefix";
                        }
                    }
                }
            }
        }, "chain-verify");
        t.setDaemon(true);
        t.start();
        return -1;
    }

    private Model.Doc freshDoc() {
        Model.Doc d = new Model.Doc();
        d.templates.addAll(Model.builtinTemplates());
        return d;
    }

    private Model.Doc loadFileDoc(File f) throws Exception {
        byte[] bytes = readAll(f);
        lastReadHash = Logic.sha256Hex(bytes);
        return Model.Doc.fromJsonBytes(decryptDocBytes(bytes));
    }

    /** Moves a corrupt file aside under a dated name, untouched.
     *  Only a verified move counts as quarantined; a failure is
     *  reported as such and the file stays where it was. */
    private void quarantine(File f) {
        if (!f.exists()) return;
        String stamp = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US)
                .format(new Date());
        for (int suffix = 0; suffix < 1000; suffix++) {
            File dest = new File(f.getParentFile(),
                    Logic.quarantineName(f.getName(), stamp, suffix));
            if (dest.exists()) continue;
            if (f.renameTo(dest)) {
                syncDir(f.getParentFile());
                quarantineTargets.remove(f.getName());
                lastQuarantinedName = dest.getName();
                refreshQuarantineList(true);
                quarantineFailed = !quarantineTargets.isEmpty();
                return;
            }
            // Rename failed: copy with verification, then remove the
            // original only once the copy is complete and synced.
            try {
                byte[] bytes = readAll(f);
                writeAtomic(dest, bytes);
                // A partial copy is not quarantine: verify length
                // and content before the original may go.
                if (dest.length() != bytes.length
                        || !Logic.sha256Hex(readAll(dest)).equals(
                                Logic.sha256Hex(bytes))) {
                    dest.delete();
                    throw new IllegalStateException("quarantine copy short");
                }
                if (!f.delete()) {
                    // The verified copy stays as evidence and the
                    // original stays at its path: partial state,
                    // reported as failed, never as quarantined.
                    throw new IllegalStateException("quarantine original kept");
                }
                syncDir(f.getParentFile());
                quarantineTargets.remove(f.getName());
                lastQuarantinedName = dest.getName();
                refreshQuarantineList(true);
                quarantineFailed = !quarantineTargets.isEmpty();
                return;
            } catch (Throwable e) {
                quarantineFailed = true;
                quarantineTargets.add(f.getName());
                return;
            }
        }
        quarantineFailed = true;
        quarantineTargets.add(f.getName());
    }

    void applyLanguage() {
        String lang = doc.settings.language;
        if ("ar".equals(lang)) L.ar = true;
        else if ("en".equals(lang)) L.ar = false;
        else L.ar = "ar".equals(java.util.Locale.getDefault().getLanguage());
    }

    boolean save() {
        synchronized (LOCK) { return saveLocked(); }
    }
    private boolean coalesceRunning;
    private boolean coalesceDirty;
    /** Background coalesced save for periodic/heartbeat writes:
     *  repeated requests fold into one full save off the UI
     *  thread. Explicit transitions still save synchronously,
     *  because their caller must know the result before it
     *  announces anything. */
    void requestSaveCoalesced() {
        synchronized (LOCK) {
            coalesceDirty = true;
            if (coalesceRunning) return;
            coalesceRunning = true;
        }
        Thread t = new Thread(new Runnable() {
            @Override public void run() {
                int failures = 0;
                while (true) {
                    synchronized (LOCK) {
                        if (!coalesceDirty) {
                            coalesceRunning = false;
                            return;
                        }
                        coalesceDirty = false;
                    }
                    if (save()) {
                        failures = 0;
                        continue;
                    }
                    failures++;
                    synchronized (LOCK) { coalesceDirty = true; }
                    if (failures >= 5) {
                        synchronized (LOCK) {
                            coalesceRunning = false;
                        }
                        return;
                    }
                    try {
                        Thread.sleep(Math.min(16000L,
                                1000L << (failures - 1)));
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        synchronized (LOCK) {
                            coalesceRunning = false;
                        }
                        return;
                    }
                }
            }
        }, "save-coalesced");
        t.setDaemon(true);
        t.start();
    }
    /** Deep snapshot, atomic under the document lock: record
     *  fields can never change halfway through the copy. */
    Model.Doc snapshotDoc() {
        synchronized (LOCK) { return Model.copyDoc(doc); }
    }
    private Logic.EventIndex storedIndex;
    private Model.Doc storedIndexDoc;
    /** Stored EventIndex, updated by tail appends only, under
     *  the one document lock: every caller (engine already
     *  holding it, UI not) takes the same single lock, so no
     *  lock-order inversion can deadlock the index against a
     *  transition. Never returns an old document's index. */
    Logic.EventIndex eventIndex() {
        synchronized (LOCK) {
            Logic.EventIndex idx =
                    storedIndexDoc == doc ? storedIndex : null;
            idx = Logic.updateEventIndex(idx, doc);
            storedIndex = idx;
            storedIndexDoc = doc;
            return idx;
        }
    }
    /** Shallow snapshots under the document lock, so UI and
     *  widget iteration can never meet a concurrent structural
     *  change halfway through a list. */
    java.util.List<Model.Area> areasSnapshot() {
        synchronized (LOCK) {
            return new java.util.ArrayList<Model.Area>(doc.areas);
        }
    }
    java.util.List<Model.Template> templatesSnapshot() {
        synchronized (LOCK) {
            return new java.util.ArrayList<Model.Template>(
                    doc.templates);
        }
    }
    java.util.List<Model.ScheduleRule> rulesSnapshot() {
        synchronized (LOCK) {
            return new java.util.ArrayList<Model.ScheduleRule>(
                    doc.rules);
        }
    }
    java.util.List<Model.Session> sessionsSnapshot() {
        synchronized (LOCK) {
            return new java.util.ArrayList<Model.Session>(
                    doc.sessions);
        }
    }
    java.util.List<Model.Event> eventsSnapshot() {
        synchronized (LOCK) {
            return new java.util.ArrayList<Model.Event>(doc.events);
        }
    }
    java.util.List<Model.ExitRequest> exitsSnapshot() {
        synchronized (LOCK) {
            return new java.util.ArrayList<Model.ExitRequest>(
                    doc.exits);
        }
    }

    private boolean saveLocked() {
        return saveLocked(false, !anchorMismatch);
    }

    /** ignoreReadOnly / writeAnchorEvenIfMismatch exist for the explicit
     *  recovery paths, which must clear their corruption/anchor flags
     *  only after the save has actually succeeded. */
    private boolean saveLocked(boolean ignoreReadOnly,
                               boolean writeAnchorEvenIfMismatch) {
        if (readOnlyUnsupported) {
            lastSaveFailed = true;
            return false;
        }
        if (readOnlyCorrupt && !ignoreReadOnly) {
            lastSaveFailed = true;
            return false;
        }
        if (quarantineFailed && !retryQuarantine()) {
            // A corrupt file still sits at its path; an ordinary
            // save must never rename over it, anchor mismatch or not.
            lastSaveFailed = true;
            return false;
        }
        File tmp = null;
        boolean committed = false;
        Model.Event tombstoneEvent = null;
        if (tombstoneFailurePending) {
            String sid = tombstoneFailureSessionId != null
                    && doc.session(tombstoneFailureSessionId) != null
                    ? tombstoneFailureSessionId : null;
            tombstoneEvent = Logic.appendEvent(doc, "manual_edit", sid,
                    "live_attempt=tombstone_write_failed",
                    System.currentTimeMillis());
            if (tombstoneEvent == null) {
                // Event cap: the failure cannot be recorded in
                // the log yet. Keep it pending and keep the
                // tombstone file: purging it now would erase
                // the only evidence with no log line and no
                // lasting warning. Every later save retries.
                tombstoneFailureUnrecorded = true;
                durabilityWarning = true;
            }
        }
        try {
            // Exact estimate at save (the cached gate value may
            // lag a direct field edit); prime the cache with it.
            long exactEstimate = Logic.estimateDocBytes(doc);
            // The estimate cache is primed only once the save
            // commits: priming before the write left a stale
            // tuple for the pre-rollback document on failure.
            if (exactEstimate > Logic.DOC_MAX_SAVE_BYTES) {
                docTooLarge = true;
                lastSaveFailed = true;
                if (tombstoneEvent != null) {
                    Logic.removeEventForRollback(doc, tombstoneEvent);
                }
                return false;
            }
            byte[] plain = doc.toJsonBytes();
            if (plain.length > Logic.DOC_MAX_SAVE_BYTES) {
                // Refuse before touching any file: the previous
                // readable copy stays exactly as it was.
                docTooLarge = true;
                lastSaveFailed = true;
                if (tombstoneEvent != null) {
                    Logic.removeEventForRollback(doc, tombstoneEvent);
                }
                return false;
            }
            docTooLarge = false;
            tmp = uniqueTmp("data.bin");
            String blobHash;
            try {
                blobHash = encryptDocToFile(plain, tmp);
            } finally { Arrays.fill(plain, (byte) 0); }
            if (mainFile().exists()) {
                // Rotate only a readable main file into the backup
                // slot; a corrupt main must never overwrite a good
                // backup. A full disk during the backup copy aborts
                // the save with main and backup both untouched —
                // it never quarantines the good main file.
                boolean mainReadable = mainFingerprintMatches();
                if (!mainReadable) {
                    try {
                        loadFileDoc(mainFile());
                        mainReadable = true;
                    } catch (Model.UnsupportedVersionException e) {
                        tmp.delete();
                        lastSaveFailed = true;
                        if (tombstoneEvent != null) {
                            Logic.removeEventForRollback(doc, tombstoneEvent);
                        }
                        return false;
                    } catch (Exception e) {
                        quarantine(mainFile());
                        if (quarantineFailed) {
                            tmp.delete();
                            lastSaveFailed = true;
                            if (tombstoneEvent != null) {
                                Logic.removeEventForRollback(doc, tombstoneEvent);
                            }
                            return false;
                        }
                    }
                }
                if (mainReadable && !anchorMismatch
                        && chainBrokenSeq < 0) {
                    try {
                        copyAtomic(mainFile(), bakFile());
                    } catch (Exception e) {
                        tmp.delete();
                        lastSaveFailed = true;
                        if (tombstoneEvent != null) {
                            Logic.removeEventForRollback(doc, tombstoneEvent);
                        }
                        return false;
                    }
                }
            }
            if (!tmp.renameTo(mainFile())) {
                // copyAtomic writes its own temp and renames; the main
                // file is never truncated in place.
                copyAtomic(tmp, mainFile());
                tmp.delete();
            }
            committed = true;
            Logic.primeEstimateCache(doc, exactEstimate);
            rememberMain(blobHash);
            if (!syncDir(mainFile().getParentFile())) {
                durabilityWarning = true;
            }
            if (writeAnchorEvenIfMismatch && chainBrokenSeq < 0
                    && !chainVerifying) {
                try {
                    writeAnchor();
                    anchorStale = false;
                    prefixAnchorPending = false;
                } catch (Throwable e) {
                    // The document is committed; a stale anchor names a
                    // prefix of this chain and is rewritten on the next
                    // save or load. Reporting failure here would split
                    // disk state from memory state.
                    anchorStale = true;
                    anchorProblem = "prefix";
                }
            } else if (writeAnchorEvenIfMismatch) {
                // Broken or still-verifying chain: the document is
                // saved, the anchor is never sealed over it.
                anchorStale = true;
                if (chainBrokenSeq >= 0) {
                    anchorMismatch = true;
                    anchorProblem = "mismatch";
                } else {
                    anchorProblem = "prefix";
                }
            }
            lastSaveFailed = false;
            savedEventCount = doc.events.size();
            if (tombstoneEvent != null) {
                tombstoneFailurePending = false;
                tombstoneFailureSessionId = null;
                tombstoneFailureUnrecorded = false;
            }
            // A committed document supersedes any close witness:
            // clear it here so no successful-save path can leave
            // an old tombstone to revert newer state. An
            // unrecorded tombstone failure is the exception: its
            // file stays until the failure line lands.
            if (pendingStateFile().exists()
                    && !tombstoneFailurePending) {
                clearPendingState();
            }
            return true;
        } catch (Throwable e) {
            if (tmp != null && !committed) tmp.delete();
            if (!committed && tombstoneEvent != null) {
                Logic.removeEventForRollback(doc, tombstoneEvent);
            }
            if (committed && tombstoneEvent != null) {
                tombstoneFailurePending = false;
                tombstoneFailureSessionId = null;
                tombstoneFailureUnrecorded = false;
            }
            lastSaveFailed = !committed;
            return committed;
        }
    }

    /** Replace the whole document (backup import). Refused during a
     *  live session; allowed as the explicit choice out of read-only
     *  corrupt state. The previous document becomes the .bak copy. */
    /** 0 refused/failed, 1 imported, 2 imported but the orphaned
     *  AI key could not be deleted (the imported document carries
     *  no provider, so the key alone cannot resurrect the link;
     *  the user is told to unlink/retry). */
    int replaceDoc(Model.Doc newDoc) {
        return replaceDoc(newDoc, false);
    }
    /** chainPreverified: the import path already verified this
     *  exact chain off the UI thread; re-verifying 100,000 hashes
     *  here would stall the interface for nothing. */
    int replaceDoc(Model.Doc newDoc, boolean chainPreverified) {
        if (keystoreTransient) return 0;
        synchronized (LOCK) {
            if (newDoc == null) return 0;
            if (readOnlyUnsupported) return 0;
            if (quarantineFailed && !retryQuarantine()) return 0;
            // Explicit import after Keystore loss: quarantine
            // every wrapped file, then a new key may be minted
            // by the save below. Partial quarantine refuses.
            if (!recoverKeystoreLossLocked()) return 0;
            if (!readOnlyCorrupt && doc.liveSession() != null) return 0;
            if (Logic.estimateDocBytes(newDoc) > Logic.DOC_MAX_SAVE_BYTES) {
                docTooLarge = true;
                return 0;
            }
            // Explicit pre-import snapshot, always, before anything
            // is replaced: the current main bytes (or the encrypted
            // current document when no main exists) are copied
            // atomically to pre-import.bin. Failure with meaningful
            // current data aborts the import untouched. Quarantined
            // evidence is never overwritten. There is no restore UI;
            // this is a fallback file, kept as promised.
            try {
                if (mainFile().exists()) {
                    copyAtomic(mainFile(), preImportFile());
                } else if (previousHasData()) {
                    File tmpSnap = uniqueTmp("pre-import.bin");
                    byte[] snapPlain = doc.toJsonBytes();
                    try {
                        encryptDocToFile(snapPlain, tmpSnap);
                    } finally {
                        Arrays.fill(snapPlain, (byte) 0);
                    }
                    if (!tmpSnap.renameTo(preImportFile())) {
                        copyAtomic(tmpSnap, preImportFile());
                        tmpSnap.delete();
                    }
                }
            } catch (Throwable e) {
                if (mainFile().exists() || previousHasData()) return 0;
            }
            Model.Doc previous = doc;
            long previousChain = chainBrokenSeq;
            boolean previousVerifying = chainVerifying;
            if (newDoc.templates.isEmpty()) {
                newDoc.templates.addAll(Model.builtinTemplates());
            }
            doc = newDoc;
            chainVerifyGeneration++;
            chainVerifying = false;
            chainBrokenSeq = chainPreverified
                    ? -1 : Logic.verifyChain(doc.events);
            if (chainBrokenSeq >= 0) {
                doc = previous;
                chainBrokenSeq = previousChain;
                applyLanguage();
                if (previousVerifying) {
                    chainBrokenSeq = verifyChainNowOrLater();
                }
                return 0;
            }
            applyLanguage();
            java.util.List<File[]> aside =
                    movePendingAsideLocked();
            if (aside == null) {
                doc = previous;
                chainBrokenSeq = previousChain;
                applyLanguage();
                if (previousVerifying) {
                    chainBrokenSeq = verifyChainNowOrLater();
                }
                return 0;
            }
            if (!saveLocked(true, true)) {
                restorePendingAsideLocked(aside);
                // Nothing was cleared: the old document and every
                // corruption/anchor flag stand exactly as before,
                // and the AI key was not touched either.
                doc = previous;
                chainBrokenSeq = previousChain;
                applyLanguage();
                if (previousVerifying) {
                    chainBrokenSeq = verifyChainNowOrLater();
                }
                return 0;
            }
            readOnlyCorrupt = false;
            anchorGate = false;
            anchorMismatch = false;
            prefixAnchorPending = false;
            prefixAnchorGeneration = ++chainVerifyGeneration;
            if (!anchorStale) anchorProblem = null;
            loadError = null;
            recoveredFromBackup = false;
            discardPendingAsideLocked(aside);
            clearPendingState();
            tombstoneFailurePending = false;
            tombstoneFailureSessionId = null;
            tombstoneFailureUnrecorded = false;
            clearPendingExportFiles();
            MainActivity.resetPendingExportState();
            // Only now, after the imported document is safely on
            // disk, is the previous AI key deleted.
            aiKeyOrphaned = !deleteAiKey();
            return aiKeyOrphaned ? 2 : 1;
        }
    }

    private boolean previousHasData() {
        return doc != null && (!doc.areas.isEmpty()
                || !doc.sessions.isEmpty() || !doc.events.isEmpty()
                || !doc.exits.isEmpty());
    }
    /** Explicit user choice after corruption: quarantined files stay,
     *  a fresh document begins. */
    boolean resolveCorruptStartFresh() {
        synchronized (LOCK) {
            if (!readOnlyCorrupt || readOnlyUnsupported
                    || keystoreTransient) return false;
            if (quarantineFailed && !retryQuarantine()) return false;
            if (!recoverKeystoreLossLocked()) return false;
            Model.Doc previous = doc;
            long previousChain = chainBrokenSeq;
            boolean previousVerifying = chainVerifying;
            chainVerifyGeneration++;
            chainVerifying = false;
            doc = freshDoc();
            chainBrokenSeq = -1;
            applyLanguage();
            java.util.List<File[]> aside =
                    movePendingAsideLocked();
            if (aside == null) {
                doc = previous;
                chainBrokenSeq = previousChain;
                applyLanguage();
                if (previousVerifying) {
                    chainBrokenSeq = verifyChainNowOrLater();
                }
                return false;
            }
            if (!saveLocked(true, true)) {
                restorePendingAsideLocked(aside);
                doc = previous;
                chainBrokenSeq = previousChain;
                applyLanguage();
                if (previousVerifying) {
                    chainBrokenSeq = verifyChainNowOrLater();
                }
                return false;
            }
            readOnlyCorrupt = false;
            anchorGate = false;
            anchorMismatch = false;
            prefixAnchorPending = false;
            prefixAnchorGeneration = ++chainVerifyGeneration;
            if (!anchorStale) anchorProblem = null;
            loadError = null;
            discardPendingAsideLocked(aside);
            clearPendingState();
            tombstoneFailurePending = false;
            tombstoneFailureSessionId = null;
            tombstoneFailureUnrecorded = false;
            clearPendingExportFiles();
            MainActivity.resetPendingExportState();
            aiKeyOrphaned = !deleteAiKey();
            return true;
        }
    }

    /** Explicit acknowledgement of an anchor mismatch: recorded in the
     *  log, then the anchor is re-established over the current tail. */
    boolean acknowledgeAnchor(long now) {
        synchronized (LOCK) {
            if (!anchorMismatch || readOnlyCorrupt
                    || readOnlyUnsupported || chainVerifying) return false;
            if (quarantineFailed && !retryQuarantine()) return false;
            // A broken chain is never sealed, acknowledgement or
            // not. One verification: the appended acknowledgement
            // is chained by construction, so the whole log is not
            // re-hashed after it. At the event cap the append is
            // refused and nothing is sealed.
            chainVerifyGeneration++;
            long broken = Logic.verifyChain(doc.events);
            chainBrokenSeq = broken;
            if (broken >= 0) return false;
            String problem = anchorProblem == null
                    ? "mismatch" : anchorProblem;
            // Idempotent: a previous acknowledgement whose
            // document committed but whose anchor write failed
            // is reused; only the save/anchor rewrite retries,
            // never a second acknowledgement line.
            boolean ackAlreadyTail =
                    Logic.anchorAckAlreadyTail(doc, problem);
            Model.Event ack = ackAlreadyTail ? null
                    : Logic.appendEvent(doc, "manual_edit", null,
                            "anchor_acknowledged=" + problem, now);
            if (!ackAlreadyTail && ack == null
                    && !Logic.ackSealWithoutLogLine(
                            doc.events.size(),
                            doc.liveSession() != null)) {
                return false;
            }
            // In the reserve zone there is no slot to record in
            // without eating a live session's emergency pair; the
            // verified chain plus explicit acknowledgement is
            // sealed by the anchor rewrite itself, and the UI
            // says no log line fits.
            if (!saveLocked(false, true)) {
                if (ack != null) Logic.removeEventForRollback(doc, ack);
                return false;
            }
            if (anchorStale) return false;
            anchorMismatch = false;
            anchorGate = false;
            anchorProblem = null;
            return true;
        }
    }

    private void rememberMain(String contentHash) {
        try {
            mainKnownSize = mainFile().length();
            mainKnownMtime = mainFile().lastModified();
            mainKnownHash = contentHash;
        } catch (Throwable e) {
            mainKnownSize = -1;
            mainKnownMtime = -1;
            mainKnownHash = null;
        }
    }
    /** Content fingerprint, not size/mtime: a same-size,
     *  same-mtime replacement of the main file is still a change
     *  and must be parsed before it may rotate into the backup. */
    private boolean mainFingerprintMatches() {
        if (mainKnownHash == null || !mainFile().exists()
                || mainFile().length() != mainKnownSize) return false;
        try {
            java.security.MessageDigest md =
                    java.security.MessageDigest.getInstance("SHA-256");
            FileInputStream in = new FileInputStream(mainFile());
            try {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) >= 0) {
                    if (n > 0) md.update(buf, 0, n);
                }
            } finally { in.close(); }
            return mainKnownHash.equals(Logic.hexOf(md.digest()));
        } catch (Throwable e) {
            return false;
        }
    }
    /** Recovery path when quarantine failed earlier (e.g. disk was
     *  full): retry moving the corrupt files; success unblocks the
     *  explicit import / start-fresh choices. */
    boolean retryQuarantine() {
        synchronized (LOCK) {
            if (!quarantineFailed) return true;
            java.util.List<String> targets =
                    new ArrayList<String>(quarantineTargets);
            for (String target : targets) {
                File f = new File(ctx.getFilesDir(), target);
                if (!f.exists()) {
                    quarantineTargets.remove(target);
                } else {
                    quarantine(f);
                }
            }
            quarantineFailed = !quarantineTargets.isEmpty();
            return !quarantineFailed;
        }
    }

    // ------------------------------------------------------------- anchor
    private void writeAnchor() throws Exception {
        Map<String, Object> m = Json.map();
        m.put("version", 1);
        m.put("eventCount", doc.events.size());
        m.put("lastHash", Logic.lastEventHash(doc));
        byte[] wrapped = wrap(Json.write(m).getBytes(StandardCharsets.UTF_8));
        File tmp = uniqueTmp("anchor.bin");
        writeAtomic(tmp, wrapped);
        if (!tmp.renameTo(anchorFile())) {
            copyAtomic(tmp, anchorFile());
            tmp.delete();
        }
        if (!syncDir(anchorFile().getParentFile())) {
            durabilityWarning = true;
        }
    }

    private Anchor readAnchor() throws Exception {
        String json = new String(unwrap(readAll(anchorFile())), StandardCharsets.UTF_8);
        Object parsed = Json.parse(json);
        if (!(parsed instanceof Map)) throw new IllegalArgumentException("anchor");
        Map<String, Object> m = Json.obj(parsed);
        Object versionValue = m.get("version");
        if (!(versionValue instanceof Json.Num)
                || !((Json.Num) versionValue).integralLexeme) {
            throw new IllegalArgumentException("anchor version");
        }
        int version = Json.integer(m, "version", 0);
        if (version > 1) {
            throw new Model.UnsupportedVersionException(
                    "unsupported anchor version: " + version);
        }
        if (version != 1) throw new IllegalArgumentException("anchor version");
        for (String k : m.keySet()) {
            if (!"version".equals(k) && !"eventCount".equals(k)
                    && !"lastHash".equals(k)) {
                throw new Model.UnsupportedVersionException(
                        "unsupported anchor field: " + k);
            }
        }
        Anchor a = new Anchor();
        a.eventCount = Json.lng(m, "eventCount", -1);
        a.lastHash = Json.str(m, "lastHash", null);
        if (a.eventCount < 0 || a.lastHash == null
                || !a.lastHash.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("anchor fields");
        }
        return a;
    }

    // ------------------------------------------------------------- crypto
    private Boolean wrapAliasExists() {
        int absent = 0;
        for (int attempt = 0; attempt < 3; attempt++) {
            try {
                KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                ks.load(null);
                if (ks.containsAlias("djnproctor_wrap")) return Boolean.TRUE;
                if (ks.getKey("djnproctor_wrap", null) != null) {
                    return Boolean.TRUE;
                }
                absent++;
                if (absent >= 3) return Boolean.FALSE;
                try { Thread.sleep(50); }
                catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return null;
                }
            } catch (Throwable e) {
                if (attempt == 0) {
                    try { Thread.sleep(50); }
                    catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        return null;
                    }
                }
            }
        }
        return null; // unknown/transient: never mint or quarantine
    }
    private SecretKey wrapKey() throws Exception {
        if (cachedWrapKey != null && !keystoreInvalidated) {
            return cachedWrapKey;
        }
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            boolean aliasPresent = ks.containsAlias("djnproctor_wrap")
                    || ks.getKey("djnproctor_wrap", null) != null;
            if (!aliasPresent && dataWrappedFileExists()) {
                Boolean confirmed = wrapAliasExists();
                if (confirmed == null) {
                    throw new KeystoreTransientException(
                            new IllegalStateException(
                                    "keystore alias unknown"));
                }
                aliasPresent = confirmed.booleanValue();
            }
            if (!aliasPresent) {
                if (anyWrappedFileExists()) {
                    // Pending/AI alone included: explicit user
                    // recovery quarantines first; opening or
                    // saving never auto-recovers over evidence.
                    keystoreKeyMissing = true;
                    throw new IllegalStateException(
                            "keystore key missing");
                }
                KeyGenerator g = KeyGenerator.getInstance(
                        KeyProperties.KEY_ALGORITHM_AES,
                        "AndroidKeyStore");
                g.init(new KeyGenParameterSpec.Builder(
                        "djnproctor_wrap",
                        KeyProperties.PURPOSE_ENCRYPT
                                | KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(
                                KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .build());
                g.generateKey();
            }
            SecretKey key =
                    (SecretKey) ks.getKey("djnproctor_wrap", null);
            if (key == null) {
                throw new KeystoreTransientException(
                        new IllegalStateException("keystore key null"));
            }
            cachedWrapKey = key;
            return key;
        } catch (KeystoreTransientException | IllegalStateException e) {
            throw e;
        } catch (Throwable e) {
            cachedWrapKey = null;
            keystoreTransient = true;
            throw new KeystoreTransientException(e);
        }
    }

    private boolean isPermanentlyInvalidated(Throwable e) {
        for (Throwable x = e; x != null; x = x.getCause()) {
            if ("android.security.keystore.KeyPermanentlyInvalidatedException"
                    .equals(x.getClass().getName())) return true;
        }
        return false;
    }
    /** Classify a Keystore cipher failure from init, update or
     *  doFinal alike: permanent invalidation and transient
     *  provider failures are never corruption evidence, and the
     *  cached wrap key is dropped either way so the next call
     *  re-reads the Keystore instead of reusing a dead key. */
    private Exception classifyKeystoreFailure(Throwable e) {
        cachedWrapKey = null;
        if (isPermanentlyInvalidated(e)) {
            keystoreKeyMissing = true;
            keystoreInvalidated = true;
            loadError = "keystore_invalidated";
            durabilityWarning = true;
            return new KeystoreInvalidatedException(e);
        }
        keystoreTransient = true;
        return new KeystoreTransientException(e);
    }
    private byte[] wrap(byte[] plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        try {
            c.init(Cipher.ENCRYPT_MODE, wrapKey());
            byte[] nonce = c.getIV();
            byte[] out = new byte[nonce.length
                    + c.getOutputSize(plain.length)];
            System.arraycopy(nonce, 0, out, 0, nonce.length);
            c.doFinal(plain, 0, plain.length, out, nonce.length);
            return out;
        } catch (java.security.InvalidKeyException
                | java.security.ProviderException e) {
            throw classifyKeystoreFailure(e);
        }
    }

    private byte[] unwrap(byte[] wrapped) throws Exception {
        if (wrapped.length < 12 + 16) throw new IllegalArgumentException("wrapped short");
        byte[] nonce = Arrays.copyOfRange(wrapped, 0, 12);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        try {
            c.init(Cipher.DECRYPT_MODE, wrapKey(),
                    new GCMParameterSpec(128, nonce));
            // A provider failure inside doFinal is Keystore
            // trouble, not a corrupt file; a bad tag still
            // propagates as corruption evidence.
            return c.doFinal(wrapped, 12, wrapped.length - 12);
        } catch (java.security.InvalidKeyException
                | java.security.ProviderException e) {
            throw classifyKeystoreFailure(e);
        }
    }

    /** Streaming form: plain beside one small cipher chunk,
     *  never plain + whole encrypted blob. Returns the blob
     *  SHA-256 hex computed while writing. */
    private String encryptDocToFile(byte[] plain, File outFile)
            throws Exception {
        SecureRandom rnd = new SecureRandom();
        byte[] dek = new byte[32];
        rnd.nextBytes(dek);
        try {
            byte[] wrappedDek = wrap(dek);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(dek, "AES"));
            byte[] nonce = c.getIV();
            java.security.MessageDigest md =
                    java.security.MessageDigest.getInstance(
                            "SHA-256");
            FileOutputStream out = new FileOutputStream(outFile);
            try {
                byte[] header = new byte[9 + wrappedDek.length + 12];
                System.arraycopy("DJNP1".getBytes(
                        StandardCharsets.US_ASCII), 0, header, 0, 5);
                header[5] = (byte) (wrappedDek.length >>> 24);
                header[6] = (byte) (wrappedDek.length >>> 16);
                header[7] = (byte) (wrappedDek.length >>> 8);
                header[8] = (byte) wrappedDek.length;
                System.arraycopy(wrappedDek, 0, header, 9,
                        wrappedDek.length);
                System.arraycopy(nonce, 0, header,
                        9 + wrappedDek.length, 12);
                out.write(header);
                md.update(header);
                int off = 0;
                while (off < plain.length) {
                    int n = Math.min(65536, plain.length - off);
                    byte[] chunk = c.update(plain, off, n);
                    if (chunk != null && chunk.length > 0) {
                        out.write(chunk);
                        md.update(chunk);
                    }
                    off += n;
                }
                byte[] tail = c.doFinal();
                if (tail != null && tail.length > 0) {
                    out.write(tail);
                    md.update(tail);
                }
                out.getFD().sync();
            } finally {
                out.close();
            }
            syncDir(outFile.getParentFile());
            return Logic.hexOf(md.digest());
        } catch (Exception e) {
            outFile.delete();
            throw e;
        } finally {
            Arrays.fill(dek, (byte) 0);
        }
    }
    private byte[] encryptDoc(byte[] plain) throws Exception {
        SecureRandom rnd = new SecureRandom();
        byte[] dek = new byte[32];
        rnd.nextBytes(dek);
        byte[] wrappedDek = wrap(dek);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(dek, "AES"));
        byte[] nonce = c.getIV();
        int ctLen = c.getOutputSize(plain.length);
        byte[] out = new byte[5 + 4 + wrappedDek.length + 12 + ctLen];
        System.arraycopy("DJNP1".getBytes(StandardCharsets.US_ASCII), 0, out, 0, 5);
        out[5] = (byte) (wrappedDek.length >>> 24);
        out[6] = (byte) (wrappedDek.length >>> 16);
        out[7] = (byte) (wrappedDek.length >>> 8);
        out[8] = (byte) wrappedDek.length;
        System.arraycopy(wrappedDek, 0, out, 9, wrappedDek.length);
        System.arraycopy(nonce, 0, out, 9 + wrappedDek.length, 12);
        try {
            c.doFinal(plain, 0, plain.length, out,
                    9 + wrappedDek.length + 12);
        } finally {
            Arrays.fill(dek, (byte) 0);
        }
        return out;
    }

    private byte[] decryptDocBytes(byte[] blob) throws Exception {
        if (blob.length < 9 + 12 + 16) throw new IllegalArgumentException("short");
        String magic = new String(blob, 0, 5, StandardCharsets.US_ASCII);
        if (!"DJNP1".equals(magic)) {
            if (magic.startsWith("DJNP") && magic.charAt(4) > '1'
                    && magic.charAt(4) <= '9') {
                throw new Model.UnsupportedVersionException(
                        "unsupported data format: " + magic);
            }
            throw new IllegalArgumentException("magic");
        }
        long wlenLong = ((long) (blob[5] & 0xff) << 24)
                | ((long) (blob[6] & 0xff) << 16)
                | ((long) (blob[7] & 0xff) << 8) | (blob[8] & 0xff);
        // Long arithmetic: a hostile wlen near 2^31 must not overflow
        // the bounds check into acceptance.
        if (wlenLong <= 0 || wlenLong > 4096
                || 9 + wlenLong + 12 > blob.length) {
            throw new IllegalArgumentException("wrapped key length");
        }
        int wlen = (int) wlenLong;
        byte[] wrappedDek = Arrays.copyOfRange(blob, 9, 9 + wlen);
        byte[] dek = unwrap(wrappedDek);
        if (dek.length != 32) throw new IllegalArgumentException("dek length");
        byte[] nonce = Arrays.copyOfRange(blob, 9 + wlen, 9 + wlen + 12);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(dek, "AES"),
                new GCMParameterSpec(128, nonce));
        byte[] pt = c.doFinal(blob, 9 + wlen + 12, blob.length - 9 - wlen - 12);
        Arrays.fill(dek, (byte) 0);
        return pt;
    }

    // -------------------------------------------------------------- AI key
    /** Stores the key bound to its destination in one wrapped
     *  record (see Logic.aiKeyRecordJson). */
    boolean setAiKey(String key, String provider, String baseUrl,
                     String model) {
        synchronized (LOCK) {
            try {
                String record = Logic.aiKeyRecordJson(key, provider,
                        baseUrl, model);
                byte[] wrapped = wrap(record.getBytes(StandardCharsets.UTF_8));
                File tmp = uniqueTmp("ai.bin");
                writeAtomic(tmp, wrapped);
                if (!tmp.renameTo(aiFile())) { copyAtomic(tmp, aiFile()); tmp.delete(); }
                if (!syncDir(aiFile().getParentFile())) {
                    durabilityWarning = true;
                }
                aiKeyCacheStamp = -1;
                return true;
            } catch (Exception e) { return false; }
        }
    }

    /** The key only when its bound destination/model match exactly;
     *  a legacy unbound key is never returned for sending. */
    String aiKeyFor(String provider, String baseUrl, String model) {
        synchronized (LOCK) {
            try {
                if (!aiFile().exists()) return null;
                String record = new String(unwrap(readAll(aiFile())),
                        StandardCharsets.UTF_8);
                return Logic.parseAiKeyRecord(record, provider, baseUrl,
                        model);
            } catch (Exception e) { return null; }
        }
    }

    boolean deleteAiKey() {
        synchronized (LOCK) {
            aiFile().delete();
            // No wrapped-key remainder in any temp file either. A
            // failed scan never reports the key gone.
            new File(ctx.getFilesDir(), "ai.bin.tmp").delete();
            File[] files = ctx.getFilesDir().listFiles();
            if (files == null) {
                durabilityWarning = true;
                return false;
            }
            boolean tempRemains = false;
            for (File f : files) {
                String n = f.getName();
                if (n.startsWith("ai.bin.") && n.endsWith(".tmp")) {
                    if (!f.delete() && f.exists()) tempRemains = true;
                }
            }
            boolean gone = !aiFile().exists() && !tempRemains;
            if (gone && !syncDir(ctx.getFilesDir())) {
                durabilityWarning = true;
            }
            return gone;
        }
    }

    boolean hasAiKey() {
        synchronized (LOCK) {
            try {
                if (!aiFile().exists()) {
                    aiKeyCacheStamp = -1;
                    return false;
                }
                long stamp = aiFile().length() * 1000003L
                        ^ aiFile().lastModified();
                if (stamp == aiKeyCacheStamp) return aiKeyCacheBound;
                String record = new String(unwrap(readAll(aiFile())),
                        StandardCharsets.UTF_8);
                aiKeyCacheBound = Logic.aiKeyRecordBound(record);
                aiKeyCacheStamp = stamp;
                return aiKeyCacheBound;
            } catch (Exception e) {
                aiKeyCacheStamp = -1;
                return false;
            }
        }
    }
    /** A key file exists even when its record is unbound/corrupt:
     *  it must stay visible and deletable, never hidden. */
    boolean aiKeyPresent() {
        synchronized (LOCK) {
            if (aiFile().exists()) return true;
            File[] files = ctx.getFilesDir().listFiles();
            if (files != null) {
                for (File f : files) {
                    String n = f.getName();
                    if (n.startsWith("ai.bin.") && n.endsWith(".tmp")) {
                        return true;
                    }
                }
            }
            return false;
        }
    }
    /** Pending-export payload wrapping with the Keystore key:
     *  CSV/PDF/backup bytes never sit in plaintext on disk. */
    byte[] wrapPending(byte[] plain) throws Exception {
        synchronized (LOCK) { return wrap(plain); }
    }
    byte[] unwrapPending(byte[] wrapped) throws Exception {
        synchronized (LOCK) { return unwrap(wrapped); }
    }
    /** Wrap header+payload segments into one output without
     *  first concatenating a second full plaintext copy. */
    byte[] wrapPendingSegments(byte[] header, byte[] payload)
            throws Exception {
        synchronized (LOCK) {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            try {
                c.init(Cipher.ENCRYPT_MODE, wrapKey());
                byte[] nonce = c.getIV();
                int total = header.length + payload.length;
                byte[] out = new byte[nonce.length
                        + c.getOutputSize(total)];
                System.arraycopy(nonce, 0, out, 0, nonce.length);
                int at = nonce.length;
                int n = c.update(header, 0, header.length, out, at);
                at += n;
                c.doFinal(payload, 0, payload.length, out, at);
                return out;
            } catch (java.security.InvalidKeyException
                    | java.security.ProviderException e) {
                throw classifyKeystoreFailure(e);
            }
        }
    }
    /** Unwrap in place into the wrapped buffer's tail region is
     *  not safe with GCM; this returns the plaintext array the
     *  cipher produced, with no extra payload copy by callers. */
    byte[] unwrapPendingInPlace(byte[] wrapped) throws Exception {
        synchronized (LOCK) { return unwrap(wrapped); }
    }

    /** Unique temp name per write, so overlapping writers (or a stale
     *  temp from a killed process) never share a path. */
    private File uniqueTmp(String base) {
        String suffix = Long.toHexString(System.nanoTime()) + "-"
                + Integer.toHexString(new SecureRandom().nextInt());
        return new File(ctx.getFilesDir(), base + "." + suffix + ".tmp");
    }
    /** Real directory fsync (open the directory itself, not a file
     *  stream over it). Returns false when the platform refuses, so
     *  callers can report reduced durability instead of hiding it. */
    static boolean syncDir(File dir) {
        if (dir == null) return false;
        FileDescriptor fd = null;
        try {
            fd = Os.open(dir.getAbsolutePath(), OsConstants.O_RDONLY, 0);
            Os.fsync(fd);
            return true;
        } catch (Throwable e) {
            return false;
        } finally {
            if (fd != null) {
                try { Os.close(fd); } catch (Throwable ignored) { }
            }
        }
    }

    // ----------------------------------------------------------------- io
    static byte[] readAll(File f) throws Exception {
        long declared = f.length();
        if (declared > 81L * 1024 * 1024) {
            throw new IllegalArgumentException("file too large");
        }
        FileInputStream in = new FileInputStream(f);
        try {
            return Logic.readBounded(in, 81 * 1024 * 1024, declared);
        } finally { in.close(); }
    }

    private static void writeAtomic(File f, byte[] bytes) throws Exception {
        FileOutputStream out = null;
        try {
            out = new FileOutputStream(f);
            out.write(bytes);
            out.getFD().sync();
            out.close();
            out = null;
        } catch (Exception e) {
            if (out != null) {
                try { out.close(); } catch (Exception ignored) { }
            }
            f.delete();
            throw e;
        }
        syncDir(f.getParentFile());
    }

    private static void copyAtomic(File from, File to) throws Exception {
        File tmp = new File(to.getParentFile(), to.getName() + "."
                + Long.toHexString(System.nanoTime()) + "-"
                + Integer.toHexString(new SecureRandom().nextInt()) + ".tmp");
        try {
            FileInputStream in = new FileInputStream(from);
            try {
                FileOutputStream out = new FileOutputStream(tmp);
                try {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = in.read(buf)) >= 0) {
                        if (n == 0) throw new IllegalStateException("stream stalled");
                        out.write(buf, 0, n);
                    }
                    out.getFD().sync();
                } finally { out.close(); }
            } finally { in.close(); }
            if (!tmp.renameTo(to)) {
                // Never truncate the destination in place: a failed
                // rename leaves the previous file fully intact.
                throw new IllegalStateException("rename failed: " + to.getName());
            }
            syncDir(to.getParentFile());
        } finally {
            if (tmp.exists()) tmp.delete();
        }
    }

}
