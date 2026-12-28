using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DjnProctor.Core;

namespace DjnProctor.App;

/// DPAPI (CurrentUser) via crypt32 P/Invoke — no extra package needed.
/// This is the Windows implementation of Core's IKeyWrapper, and it also
/// protects the AI key and the small app-state file. Keys never enter the
/// data document, exports, or logs.
public static class Dpapi
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Blob { public int cbData; public IntPtr pbData; }

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptProtectData(ref Blob pDataIn, string? szDataDescr,
        IntPtr pOptionalEntropy, IntPtr pvReserved, IntPtr pPromptStruct, int dwFlags, ref Blob pDataOut);
    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptUnprotectData(ref Blob pDataIn, IntPtr ppszDataDescr,
        IntPtr pOptionalEntropy, IntPtr pvReserved, IntPtr pPromptStruct, int dwFlags, ref Blob pDataOut);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr hMem);

    private const int CRYPTPROTECT_UI_FORBIDDEN = 0x1;

    public static byte[] Protect(byte[] plain,
        string purpose = "DjnProctor") =>
        Run(plain, protect: true, purpose);
    public static byte[] Unprotect(byte[] cipher) =>
        Run(cipher, protect: false, "DjnProctor");

    private static byte[] Run(byte[] input, bool protect,
        string purpose)
    {
        var inBlob = new Blob { cbData = input.Length, pbData = Marshal.AllocHGlobal(input.Length) };
        try
        {
            Marshal.Copy(input, 0, inBlob.pbData, input.Length);
            var outBlob = new Blob();
            bool ok = protect
                ? CryptProtectData(ref inBlob, purpose, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, ref outBlob)
                : CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, ref outBlob);
            if (!ok) throw new CryptographicException("DPAPI failed: " + Marshal.GetLastWin32Error());
            try
            {
                var result = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
                return result;
            }
            finally
            {
                // Zero the unmanaged output (plaintext on
                // unprotect) before freeing it. The purpose
                // description is metadata only, so existing
                // blobs still unprotect.
                if (outBlob.pbData != IntPtr.Zero)
                    for (int i = 0; i < outBlob.cbData; i++)
                        Marshal.WriteByte(outBlob.pbData, i, 0);
                LocalFree(outBlob.pbData);
            }
        }
        finally
        {
            // Plaintext (or ciphertext) copy does not linger in
            // unmanaged memory.
            for (int i = 0; i < input.Length; i++)
                Marshal.WriteByte(inBlob.pbData, i, 0);
            Marshal.FreeHGlobal(inBlob.pbData);
        }
    }
}

public sealed class DpapiKeyWrapper : IKeyWrapper
{
    public byte[] Wrap(byte[] key) =>
        Dpapi.Protect(key, "DjnProctor data-key");
    public byte[] Unwrap(byte[] wrapped) => Dpapi.Unprotect(wrapped);
}

/// Local time formatting for the UI. All stored timestamps stay epoch ms UTC
/// (Core TimeUtil); this only renders them.
public static class Time
{
    public static long NowMs() => TimeUtil.NowMs();
    public static DateTime Local(long ms) => DateTimeOffset.FromUnixTimeMilliseconds(ms).LocalDateTime;
    public static long Ms(DateTime local) =>
        TimeUtil.LocalWallToEpochMs(local, TimeZoneInfo.Local);
    public static string Fmt(long ms) => Local(ms).ToString(
        "yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture);
}

/// The encrypted Core data document plus Windows app state.
/// Document encryption, integrity log, scoring and every other rule live in
/// DjnProctor.Core; this class only wires DPAPI and files to it.
public sealed class Store
{
    // Local, not Roaming: the DPAPI (CurrentUser) keys that protect
    // this data do not roam, so a roaming copy on another machine or
    // profile would be undecryptable and look corrupt. Data is per
    // Windows account, on this machine.
    public static readonly string Dir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DjnProctor");
    private static readonly string RoamingDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "DjnProctor");
    private static string MainFile => Path.Combine(Dir, "data.bin");
    private static string AppStateFile => Path.Combine(Dir, "app-state.dpapi");
    private static string AiKeyFile => Path.Combine(Dir, "ai-key.dpapi");
    private static string ReplaceJournalFile =>
        Path.Combine(Dir, "replace-journal.dpapi");

    public DataDocument Data { get; private set; } = new();
    public AppState State { get; private set; } = new();
    public string? LoadWarning { get; private set; }
    public bool ChainBroken { get; private set; }
    /// <summary>Main was corrupt and the backup copy loaded
    /// Reported separately from any anchor gate
    /// standing beside it, never overwritten by it.</summary>
    public bool RecoveredFromBackup { get; private set; }
    /// <summary>The corrupt main actually moved to quarantine;
    /// false means it still stands in place (gated load or a
    /// failed move) and messages must say so.</summary>
    public bool MainQuarantined { get; private set; }
    /// <summary>Both data copies corrupt: quarantined untouched, app is
    /// read-only until the user explicitly chooses fresh start or import.</summary>
    public bool ReadOnly { get; private set; }
    /// <summary>Data written by a newer version: read-only and
    /// distinct from corruption — never quarantined, never
    /// replaced by import or fresh start in this build.</summary>
    public bool FutureVersion { get; private set; }
    /// <summary>Anchor missing/mismatched/corrupt, or data deleted while
    /// the anchor remains: nothing is saved (no .bak rotation, no anchor
    /// rewrite) until the user explicitly acknowledges.</summary>
    public bool AnchorGatePending { get; private set; }
    /// <summary>Read-only quarantine or the anchor gate: no sessions, no
    /// hosts changes, no process closing, no AI link/unlink, and no
    /// app-state save until the user explicitly decides.</summary>
    public bool Gated => ReadOnly || AnchorGatePending;
    public bool AppStateCorrupt { get; private set; }
    /// <summary>App-state loaded but structurally repaired (distinct
    /// from corrupt-and-quarantined): reported as its own message.</summary>
    public bool AppStateRepaired { get; private set; }
    /// <summary>Document nearing an import ceiling (collection name).</summary>
    public string? GrowthWarning { get; private set; }
    /// <summary>Last exact document JSON size, measured at load
    /// (from the bytes actually read) and after every background
    /// save. Size gates read this cache; the whole document is
    /// never serialised on the UI thread to measure it.</summary>
    public long CachedJsonBytes { get; private set; }
    /// <summary>Machine-owner marker exists but is oversized/invalid:
    /// possibly planted; its contents are not trusted.</summary>
    public bool OwnerMarkerSuspicious { get; private set; }
    /// <summary>After an update handoff the old process must not save
    /// over the new copy's state on shutdown.</summary>
    private volatile bool _suppressShutdownSave;
    public bool SuppressShutdownSave
    {
        get => _suppressShutdownSave;
        set => _suppressShutdownSave = value;
    }
    /// <summary>Unlink cancels in-flight AI sends under this
    /// gate's lock before the key is deleted.</summary>
    public AiSendGate AiGate { get; } = new();
    public void CancelAiSendsForUnlink() =>
        AiGate.CancelForUnlink();
    /// <summary>Re-link cancels in-flight sends exactly as
    /// unlink does, before the new key/settings land.</summary>
    public void CancelAiSendsForRelink() =>
        AiGate.CancelForRelink();
    /// <summary>The AI key file exists but cannot be unwrapped (corrupt
    /// or protected by a different Windows account): reported, never
    /// silently treated as linked-but-failing.</summary>
    public bool AiKeyCorrupt { get; private set; }
    /// <summary>Data was moved from the old Roaming folder.</summary>
    public bool MigratedFromRoaming { get; private set; }
    /// <summary>Both Local and Roaming data exist; Local is used.</summary>
    public bool RoamingDataAlsoExists { get; private set; }
    /// <summary>Another Windows account has run Djn Proctor on this
    /// machine. Its profile, DPAPI keys and hosts token are separate;
    /// this account's data is its own.</summary>
    public bool OtherAccountSeen { get; private set; }
    public string? OtherAccountName { get; private set; }
    /// <summary>Last background-save failure, surfaced once by the UI.</summary>
    public string? LastSaveError { get; private set; }
    /// <summary>What the last explicit save actually did, so a
    /// partial save is never reported as a complete one or as a
    /// clean rollback.</summary>
    public enum SaveOutcome
    {
        Complete, DocumentOnly, Failed, Gated,
    }
    public SaveOutcome LastSaveOutcome { get; private set; } =
        SaveOutcome.Complete;
    public bool AiKeyDeleteFailed { get; private set; }
    public bool AnchorAckDocumentedWithoutLog { get; private set; }
    public bool DataDirSuspicious { get; private set; }
    /// <summary>Precise ACL finding that gated the load
    /// (reparse, write-others, foreign-owner, null-dacl).</summary>
    public string? DataDirGateReason { get; private set; }
    /// <summary>Precise ACL finding that warns but does not
    /// lock: FAT/network volume, read grants to others, an
    /// unreadable ACL, a shared parent.</summary>
    public string? DataDirWarning { get; private set; }
    private long _anchorCount;
    private string _anchorHash = IntegrityLog.GenesisHash;
    private string? _bootId;
    /// <summary>Boot/logon identity from the volatile registry key:
    /// present for this logon session only, never derived from the
    /// wall clock.</summary>
    public string CurrentBootId => _bootId ??= Native.BootId();
    public bool ToastRestoreFailed { get; private set; }
    public IReadOnlyList<string> QuarantinedFiles { get; private set; } = Array.Empty<string>();

    private readonly EncryptedDocumentStore _docStore =
        new(MainFile, new DpapiKeyWrapper());
    private IntegrityLog _log = new(new List<IntegrityEvent>());

 /// <summary>Pre-migration gate probe: the
    /// dataset that would migrate is read with no side
    /// effects first; a future-version, corrupt, or
    /// anchor-mismatched dataset (anchor beside its own
    /// main) never migrates before the gate is known. A
    /// half-move whose anchor still stands on the other
    /// side is not a mismatch and resumes.</summary>
    private bool MigrationGateBlocks()
    {
        try
        {
            string roamingMain = Path.Combine(RoamingDir,
                "data.bin");
            string main = File.Exists(MainFile)
                ? MainFile : roamingMain;
            if (!File.Exists(main)) return false;
            var probe = new EncryptedDocumentStore(main,
                new DpapiKeyWrapper())
                .Load(allowSideEffects: false);
            if (probe.Status
                    == EncryptedDocumentStore.LoadStatus
                        .FutureVersion
                || probe.Document is null)
                return true;
            return File.Exists(main + ".anchor")
                && probe.Anchor
                    != EncryptedDocumentStore.AnchorStatus.Ok;
        }
        catch { return true; }
    }

    public void Load()
    {
        // Gate first, side effects after: the document is probed
        // with no writes, deletes, migration, quarantine, or key
        // migration until it is known whether a gate stands.
        // A junction/symlink/DACL problem is a gate too, and a
        // reparse point is never even read through.
        CheckDataDir();
        // A half-finished Roaming-to-Local move resumes
        // before the gate probe: main here with its anchor
        // still in Roaming (or the reverse) is a migration
        // to finish, not an anchor mismatch, and the
        // app-state/AI-key files move with the data.
        // Crash after copying main+anchor, before rename:
        // identical copies resume device files; distinct
        // complete datasets never merge.
        if (!DataDirSuspicious && !MigrationGateBlocks()
            && File.Exists(MainFile)
            && File.Exists(MainFile + ".anchor")
            && File.Exists(Path.Combine(RoamingDir, "data.bin"))
            && File.Exists(Path.Combine(RoamingDir,
                "data.bin.anchor"))
            && ((File.Exists(Path.Combine(RoamingDir,
                        "app-state.dpapi"))
                    && !File.Exists(AppStateFile))
                || (File.Exists(Path.Combine(RoamingDir,
                        "ai-key.dpapi"))
                    && !File.Exists(AiKeyFile)))
            && SameFileBytes(MainFile,
                Path.Combine(RoamingDir, "data.bin"))
            && SameFileBytes(MainFile + ".anchor",
                Path.Combine(RoamingDir, "data.bin.anchor")))
            MigrateFromRoaming();
        if (!DataDirSuspicious && !MigrationGateBlocks()
            && File.Exists(MainFile)
            && File.Exists(Path.Combine(RoamingDir, "data.bin"))
            && ((File.Exists(Path.Combine(RoamingDir,
                        "data.bin.anchor"))
                    && !File.Exists(MainFile + ".anchor"))
                || (File.Exists(Path.Combine(RoamingDir,
                        "app-state.dpapi"))
                    && !File.Exists(AppStateFile))
                || (File.Exists(Path.Combine(RoamingDir,
                        "ai-key.dpapi"))
                    && !File.Exists(AiKeyFile)))
            && MigrationResume.ShouldResumeIdenticalMain(
                true, File.Exists(MainFile + ".anchor"),
                true, File.Exists(Path.Combine(RoamingDir,
                    "data.bin.anchor")),
                File.Exists(Path.Combine(RoamingDir,
                    "app-state.dpapi")),
                File.Exists(Path.Combine(RoamingDir,
                    "ai-key.dpapi")),
                File.Exists(AppStateFile),
                File.Exists(AiKeyFile),
                SameFileBytes(MainFile,
                    Path.Combine(RoamingDir, "data.bin")),
                File.Exists(MainFile + ".anchor")
                    && File.Exists(Path.Combine(RoamingDir,
                        "data.bin.anchor"))
                    && SameFileBytes(MainFile + ".anchor",
                        Path.Combine(RoamingDir,
                            "data.bin.anchor"))))
            MigrateFromRoaming();
        // Identical main in both trees: finish the move
        // (rename Roaming sources) even when no device file
        // is missing, so a later local deletion cannot
        // resurrect the Roaming copy.
        if (!DataDirSuspicious && !MigrationGateBlocks()
            && File.Exists(MainFile)
            && File.Exists(Path.Combine(RoamingDir, "data.bin"))
            && SameFileBytes(MainFile,
                Path.Combine(RoamingDir, "data.bin"))
            && !(File.Exists(MainFile + ".anchor")
                && File.Exists(Path.Combine(RoamingDir,
                    "data.bin.anchor"))
                && !SameFileBytes(MainFile + ".anchor",
                    Path.Combine(RoamingDir,
                        "data.bin.anchor"))))
            MigrateFromRoaming();
        if (!DataDirSuspicious && !MigrationGateBlocks() && MigrationResume.ShouldResume(
                File.Exists(MainFile),
                File.Exists(MainFile + ".anchor"),
                File.Exists(Path.Combine(RoamingDir, "data.bin")),
                File.Exists(Path.Combine(RoamingDir,
                    "data.bin.anchor")),
                File.Exists(Path.Combine(RoamingDir,
                    "app-state.dpapi")),
                File.Exists(Path.Combine(RoamingDir,
                    "ai-key.dpapi")),
                File.Exists(AppStateFile), File.Exists(AiKeyFile),
                File.Exists(Path.Combine(RoamingDir,
                    "data.bin.moved-to-local")),
                MigrationInProgressFiles().Count > 0))
            MigrateFromRoaming();
        bool localStands = _docStore.Exists
            || File.Exists(MainFile + ".anchor");
        string roamingMain = Path.Combine(RoamingDir, "data.bin");
        bool roamingStands = !localStands
            && (File.Exists(roamingMain)
                || File.Exists(roamingMain + ".bak")
                || File.Exists(roamingMain + ".anchor"));
        EncryptedDocumentStore.LoadResult result;
        bool sourceExists;
        if (DataDirSuspicious)
        {
            result = new EncryptedDocumentStore.LoadResult(
                null, EncryptedDocumentStore.LoadStatus.NotFound,
                EncryptedDocumentStore.AnchorStatus.Missing, 0, 0);
            sourceExists = localStands || roamingStands;
        }
        else if (roamingStands)
        {
            var roamingStore = new EncryptedDocumentStore(
                roamingMain, new DpapiKeyWrapper());
            result = roamingStore.Load(allowSideEffects: false);
            sourceExists = roamingStore.Exists;
        }
        else
        {
            result = _docStore.Load(allowSideEffects: false);
            sourceExists = _docStore.Exists;
        }
        bool gated = DataDirSuspicious
            || result.Status
                == EncryptedDocumentStore.LoadStatus.FutureVersion
            || (result.Document is null && sourceExists)
            || (result.Document is not null
                && result.Anchor
                    != EncryptedDocumentStore.AnchorStatus.Ok)
            || (result.Document is null && !sourceExists
                && result.Anchor
                    != EncryptedDocumentStore.AnchorStatus.Missing);
        if (gated)
        {
            // Nothing is written, deleted, migrated, or
            // quarantined while the gate stands. A junction/
            // reparse or broken-dir gate reads nothing through
            // the suspicious path at all: no owner marker, no
            // app-state, no AI peek. Other gates (anchor/
            // corruption) may read app-state read-only.
            if (!DataDirSuspicious)
            {
                CheckMachineOwner(readOnly: true);
                State = LoadAppState(quarantine: false);
                if (State.Sanitize(Time.NowMs())
                    && !AppStateCorrupt)
                    AppStateRepaired = true;
            }
        }
        else
        {
            MigrateFromRoaming();
            CheckMachineOwner();
            Directory.CreateDirectory(Dir);
            AtomicFile.CleanupOrphanTemps(AppStateFile);
            AtomicFile.CleanupOrphanTemps(AiKeyFile);
            AtomicFile.CleanupMigratingTemps(Dir);
            State = LoadAppState();
            if (State.Sanitize(Time.NowMs()) && !AppStateCorrupt)
                AppStateRepaired = true;
            if (roamingStands)
            {
                // Migration landed the files locally; load them
                // from their real home with side effects allowed.
                result = _docStore.Load();
                sourceExists = _docStore.Exists;
            }
            else
            {
                string? quarantined =
                    _docStore.RunDeferredLoadSideEffects(result);
                if (quarantined is not null)
                    result = result with
                    { QuarantinedMain = quarantined };
            }
        }
        CachedJsonBytes = result.DocumentBytes;
        _anchorCount = result.AnchorEventCount;
        _anchorHash = result.AnchorHash ?? IntegrityLog.GenesisHash;
        if (result.AnchorAckAt is not null)
            AnchorAckDocumentedWithoutLog = true;
        if (result.Document is not null)
        {
            Data = result.Document;
            if (result.RecoveredFromBackup)
            {
                RecoveredFromBackup = true;
                MainQuarantined =
                    result.QuarantinedMain is not null;
                LoadWarning = "main-corrupt-backup-used";
                if (result.QuarantinedMain is not null)
                    QuarantinedFiles = new[] { result.QuarantinedMain };
            }
            if (result.Anchor != EncryptedDocumentStore.AnchorStatus.Ok)
            {
                // Anchor gate is not a broken chain
                // -- ChainBroken comes only from Verify
                // below, so the two messages never conflate.
                AnchorGatePending = true;
                LoadWarning = "anchor-gate";
            }
        }
        else if (result.Status == EncryptedDocumentStore.LoadStatus.FutureVersion)
        {
            Data = new DataDocument();
            ReadOnly = true;
            FutureVersion = true;
            LoadWarning = "future-version-readonly";
        }
        else if (sourceExists && !DataDirSuspicious)
        {
            // Both copies corrupt: read-only, and the files stay
            // exactly where they are until the user explicitly
            // chooses fresh start or import, which quarantines
            // them first. Nothing is moved behind the gate.
            Data = new DataDocument();
            ReadOnly = true;
            LoadWarning = "both-corrupt-readonly";
        }
        else if (result.Anchor != EncryptedDocumentStore.AnchorStatus.Missing)
        {
            AnchorGatePending = true;
            LoadWarning = "anchor-gate";
        }
        if (DataDirSuspicious)
        {
            ReadOnly = true;
            LoadWarning ??= "data-dir-" + (DataDirGateReason ?? "reparse");
        }
        _log = new IntegrityLog(Data.Events);
        // A leftover replace journal is decided against
        // the document that actually loaded, before any
        // cleanup judges the state against it. Restored
        // quarantine copies mean the document on disk is
        // the old one again: reload it honestly.
        if (RecoverReplaceJournal(result.Document is not null))
        {
            var reloaded = _docStore.Load(
                allowSideEffects: false);
            if (reloaded.Document is not null)
            {
                Data = reloaded.Document;
                _log = new IntegrityLog(Data.Events);
                ReadOnly = true;
                LoadWarning = "both-corrupt-readonly";
            }
        }
        // Absent-reference cleanup judges only against a
        // document that actually loaded: the empty
        // placeholder behind a gate must not clear the
        // real state's cooldown/runtime in memory.
        if (result.Document is not null)
            State.Sanitize(Time.NowMs(), Data.ExitRequests,
                Data.Sessions);
        else
            State.Sanitize(Time.NowMs());
        if (DataDirSuspicious)
            // App-state was never read through the suspicious
            // path: a token invented by Sanitize is not the
            // real section token, and cleanup with it would
            // sweep legacy sections while leaving the real
            // one. No token, no cleanup.
            State.HostsToken = "";
        if (!Gated)
            State.PruneExpiredCodes(Data.ExitRequests);
        ChainBroken = ChainBroken || !IntegrityLog.Verify(Data.Events).Ok;
        GrowthWarning = DocumentBounds.GrowthWarning(
            Data, CachedJsonBytes);
        if (!DataDirSuspicious && HasAiKey && !Gated)
            CleanupOrphanAiKey();
        else if (!DataDirSuspicious && HasAiKey)
            PeekAiKeyCorrupt();
        ApplyRuntime();
        if (!Gated) ConvertPendingExits();
        BackfillMonotonicAccounting();
    }

    /// <summary>Read-only AI-key health check for gated load:
    /// reports corruption without migrating a legacy key or
    /// deleting an orphan behind the gate.</summary>
    private void PeekAiKeyCorrupt()
    {
        try
        {
            var (key, _, _) = ReadAiKeyRecord();
            AiKeyCorrupt = key is null
                || !AiGuard.IsValidApiKey(key);
        }
        catch { AiKeyCorrupt = true; }
    }

    /// <summary>A pending exit request left by a crash stands as a
    /// rejection. Runs on load and again when the anchor gate
    /// lifts, so a pending request inside the gate still converts.</summary>
    public void ConvertPendingExits()
    {
        // Exactly once, judged by normalised id key in
        // Core: a non-canonical SessionId spelling beside
        // a canonical rejection event (or the reverse)
        // never re-records the rejection on every load.
        foreach (var r in IntegrityLog
                     .PendingExitsNeedingRejectionEvent(Data))
            Log(EventTypes.ExitRejected,
                Validation.NormalizedIdKey(r.SessionId),
                "reason=pending_interrupted");
    }

    /// <summary>The data directory and every sensitive file in
    /// it must be ours: a junction, symlink, or other reparse
    /// point, a foreign owner, or a world-writable DACL on the
    /// directory, data.bin, its backup/anchor, app-state, or
    /// the AI key means nothing is read through it and nothing
    /// is written, because DPAPI data and the AI key live
    /// there. Read-only inspection; never a side effect.</summary>
    private void CheckDataDir()
    {
        // Policy (Core AclGatePolicy): a reparse point or a
        // write-class grant to others on local NTFS gates.
        // FAT/exFAT (no ACLs to fix), a network/redirected
        // profile, a shared parent, read-only grants to
        // others/groups, and an unreadable ACL warn with the
        // precise reason and keep working — DPAPI still
        // protects the contents, and a permanent misleading
        // lock on a volume the user cannot re-ACL helps
        // nobody. An old Roaming folder is judged only while
        // migration actually needs it.
        try
        {
            // Broken data dir is a gate, never a crash: Dir
            // (or its parent, or RoamingDir) standing as a
            // file, or a sensitive path standing as a
            // directory, locks read-only with a precise reason.
            bool BrokenPath(string path, bool wantDir) =>
                wantDir ? File.Exists(path)
                    : Directory.Exists(path);
            if (BrokenPath(Dir, true)
                || BrokenPath(RoamingDir, true)
                || (Path.GetDirectoryName(Dir) is { } parentPath
                    && File.Exists(parentPath))
                || BrokenPath(MainFile, false)
                || BrokenPath(MainFile + ".bak", false)
                || BrokenPath(MainFile + ".anchor", false)
                || BrokenPath(AppStateFile, false)
                || BrokenPath(AiKeyFile, false)
                || string.IsNullOrWhiteSpace(
                    Environment.GetFolderPath(
                        Environment.SpecialFolder
                            .LocalApplicationData)))
            {
                DataDirSuspicious = true;
                ReadOnly = true;
                DataDirGateReason = "broken-data-dir";
                LoadWarning = "data-dir-broken-data-dir";
                return;
            }
            string? mySid = null;
            if (OperatingSystem.IsWindows())
            {
                using var identity =
                    System.Security.Principal.WindowsIdentity.GetCurrent();
                mySid = identity.User?.Value;
            }
            AclGatePolicy.VolumeKind VolumeOfPath(string path)
            {
                try
                {
                    string full = Path.GetFullPath(path);
                    bool unc = full.StartsWith("\\\\",
                        StringComparison.Ordinal);
                    string? rootPath = Path.GetPathRoot(full);
                    var drive = rootPath is null ? null
                        : new DriveInfo(rootPath);
                    return AclGatePolicy.VolumeOf(
                        drive?.DriveFormat,
                        drive?.DriveType == DriveType.Network,
                        unc);
                }
                catch { return AclGatePolicy.VolumeKind.LocalNtfs; }
            }
            // Returns the precise finding, or null when clean.
            string? Finding(string path, bool isDir,
                bool judgeGroupRead = true, bool judgeOwner = true,
                bool replacementOnly = false)
            {
                bool exists = isDir
                    ? Directory.Exists(path) : File.Exists(path);
                if (!exists) return null;
                var info = isDir
                    ? (FileSystemInfo)new DirectoryInfo(path)
                    : new FileInfo(path);
                if (info.LinkTarget is not null
                    || (info.Attributes
                        & FileAttributes.ReparsePoint) != 0)
                    return "reparse";
                if (!OperatingSystem.IsWindows() || mySid is null)
                    return null;
                try
                {
                    var security = isDir
                        ? (System.Security.AccessControl.FileSystemSecurity)
                            new DirectoryInfo(path).GetAccessControl()
                        : new FileInfo(path).GetAccessControl();
                    var owner = security.GetOwner(
                        typeof(System.Security.Principal.SecurityIdentifier))
                        as System.Security.Principal.SecurityIdentifier;
                    const string trustedInstaller =
                        "S-1-5-80-956008885-3418522649-"
                        + "1831038044-1853292631-2271478464";
                    if (judgeOwner && owner is null)
                        return "owner-unreadable";
                    if (judgeOwner && owner is not null
                        && !AclVerdict.SidEquals(
                            owner.Value, mySid)
                        && !AclVerdict.SidEquals(
                            owner.Value, "S-1-5-18")
                        && !AclVerdict.SidEquals(
                            owner.Value, "S-1-5-32-544")
                        && !AclVerdict.SidEquals(
                            owner.Value, trustedInstaller))
                        return "foreign-owner";
                    string sddl = security
                        .GetSecurityDescriptorSddlForm(
                            System.Security.AccessControl
                                .AccessControlSections.Access);
                    if (sddl.Contains("D:NO_ACCESS_CONTROL")
                        || !sddl.Contains("D:"))
                        return "null-dacl";
                    // Constituent bits only, never the
                    // FullControl composite: its read bits
                    // made a read-only grant gate as
 // Write-others.
                    var dangerous = replacementOnly
                        ? (System.Security.AccessControl
                            .FileSystemRights)
                            AclVerdict.ReplacementRights
                        : (System.Security.AccessControl
                            .FileSystemRights)
                            AclVerdict.WriteRights;
                    var rules = security
                        .GetAccessRules(true, true,
                            typeof(System.Security.Principal.SecurityIdentifier))
                        .Cast<System.Security.AccessControl.FileSystemAccessRule>()
                        .ToList();
                    // Inherit-only on a directory exposes its
                    // children and is judged; on a file it
                    // grants nothing. Broad explicit Deny
                    // (Everyone/Authenticated Users) nets
                    // against narrower grants.
                    var facts = rules.Select(r => new AclRuleFact(
                        r.IdentityReference.Value,
                        r.AccessControlType
                            == System.Security.AccessControl
                                .AccessControlType.Allow,
                        r.IsInherited,
                        (int)r.FileSystemRights,
                        (r.PropagationFlags
                            & System.Security.AccessControl
                                .PropagationFlags.InheritOnly) != 0,
                        (int)r.InheritanceFlags)).ToList();
                    string? readFinding = null;
                    foreach (string sid in facts
                                 .Select(f => f.Principal)
                                 .Distinct())
                    {
                        if (AclVerdict.SidEquals(sid, mySid)
                            || AclVerdict.SidEquals(
                                sid, "S-1-5-18")
                            || AclVerdict.SidEquals(
                                sid, "S-1-5-32-544")
                            || AclVerdict.SidEquals(
                                sid, trustedInstaller)
                            || AclVerdict.IsCreatorPlaceholder(sid)
                            // OWNER RIGHTS is the owner alone,
                            // judged by foreign-owner above.
                            || AclVerdict.IsOwnerRightsPlaceholder(sid))
                            continue;
                        // JudgeRights: in a replacementOnly
                        // ancestor verdict, Delete from the
                        // inherit-only child surface (default
                        // drive-root Modify) is not merged.
                        int allowedBits = AclVerdict.JudgeRights(
                            facts, sid, isDir, replacementOnly);
                        var allowed =
                            (System.Security.AccessControl
                                .FileSystemRights)allowedBits;
                        if ((allowed & dangerous) != 0)
                            return "write-others";
                        if (judgeGroupRead
                            && ((int)allowed
                                & AclVerdict.ReadRights) != 0)
                            readFinding = "read-others";
                    }
                    return readFinding;
                }
                catch { return "acl-unreadable"; }
            }
            bool Apply(string path, string? finding)
            {
                if (finding is null) return false;
                var verdict = AclGatePolicy.Decide(
                    VolumeOfPath(path), finding);
                if (verdict == AclGatePolicy.Verdict.Gate)
                {
                    DataDirSuspicious = true;
                    ReadOnly = true;
                    DataDirGateReason = finding;
                    LoadWarning = "data-dir-" + finding;
                    return true;
                }
                if (verdict == AclGatePolicy.Verdict.Warn)
                    DataDirWarning ??= finding;
                return false;
            }
            bool roamingNeeded =
                !File.Exists(MainFile)
                || File.Exists(Path.Combine(RoamingDir,
                    "data.bin.moved-to-local"))
                || File.Exists(Path.Combine(RoamingDir,
                    "data.bin"))
                || File.Exists(Path.Combine(RoamingDir,
                    "data.bin.bak"))
                || File.Exists(Path.Combine(RoamingDir,
                    "data.bin.anchor"))
                || File.Exists(Path.Combine(RoamingDir,
                    "app-state.dpapi"))
                || File.Exists(Path.Combine(RoamingDir,
                    "ai-key.dpapi"));
            foreach (string start in roamingNeeded
                         ? new[] { Dir, RoamingDir }
                         : new[] { Dir })
            {
                if (!AtomicFile.HasReparseAncestor(
                        Path.Combine(start, "probe")))
                    continue;
                // A redirected profile (network volume) is a
                // warning, not a permanent lock; a local
                // junction into the tree gates.
                if (Apply(start, "reparse")) return;
            }
            string? exeDir = Path.GetDirectoryName(
                Environment.ProcessPath ?? "");
            foreach (var (dir, prefix) in new[]
                     {
                         (exeDir ?? "", "exe-dir"),
                         (Path.Combine(Dir, "updates"), "updates"),
                     })
            {
                if (dir.Length == 0 || !Directory.Exists(dir))
                    continue;
                string? f = Finding(dir, true,
                    judgeGroupRead: false, judgeOwner: true);
                string? named = f switch
                {
                    "foreign-owner" => prefix + "-foreign-owner",
                    "acl-unreadable" => prefix + "-acl-unreadable",
                    _ => f,
                };
                if (Apply(dir, named)) return;
            }
            var paths = new List<(string, bool)>
            {
                (Dir, true), (MainFile, false),
                (MainFile + ".bak", false),
                (MainFile + ".anchor", false),
                (AppStateFile, false), (AiKeyFile, false),
            };
            if (roamingNeeded)
            {
                paths.Add((RoamingDir, true));
                paths.Add((Path.Combine(RoamingDir, "data.bin"), false));
                paths.Add((Path.Combine(RoamingDir,
                    "data.bin.bak"), false));
                paths.Add((Path.Combine(RoamingDir,
                    "data.bin.anchor"), false));
                paths.Add((Path.Combine(RoamingDir,
                    "app-state.dpapi"), false));
                paths.Add((Path.Combine(RoamingDir,
                    "ai-key.dpapi"), false));
            }
            foreach (var (path, isDir) in paths)
                if (Apply(path, Finding(path, isDir))) return;
            // Parent and exe file: a writable parent replaces
            // Dir wholesale; a writable exe replaces the code.
            string? dataParent = Path.GetDirectoryName(Dir);
            if (dataParent is not null
                && Directory.Exists(dataParent))
            {
                string? f = Finding(dataParent, true,
                    judgeGroupRead: false, judgeOwner: true);
                string? named = f switch
                {
                    "write-others" => "parent-write-others",
                    "foreign-owner" => "parent-foreign-owner",
                    "null-dacl" => "parent-null-dacl",
                    "acl-unreadable" => "parent-acl-unreadable",
                    _ => f,
                };
                if (named is not null
                    && Apply(dataParent, named)) return;
            }
            // Grandparent and higher ancestors:
            // replacement rights there replace the whole
            // tree; ordinary Write on a high ancestor is
            // normal Windows and does not gate.
            string? ancestor = dataParent is null ? null
                : Path.GetDirectoryName(dataParent);
            while (ancestor is not null
                && Directory.Exists(ancestor))
            {
                // A foreign ancestor owner can re-ACL and
                // replace the whole tree: judged, not
 // Skipped.
                string? f = Finding(ancestor, true,
                    judgeGroupRead: false, judgeOwner: true,
                    replacementOnly: true);
                string? named = f switch
                {
                    "write-others" => "ancestor-write-others",
                    "foreign-owner" =>
                        "ancestor-foreign-owner",
                    "owner-unreadable" =>
                        "ancestor-owner-unreadable",
                    "null-dacl" => "ancestor-null-dacl",
                    "acl-unreadable" =>
                        "ancestor-acl-unreadable",
                    _ => f,
                };
                if (named is not null
                    && Apply(ancestor, named)) return;
                string? up = Path.GetDirectoryName(ancestor);
                if (up is null || up == ancestor) break;
                ancestor = up;
            }
            // Ancestors of the exe directory, judged like
            // data ancestors: replacement rights or a
            // foreign owner there replaces the whole exe
            // tree, however clean the exe directory itself
            // is. The exe directory was judged above; start
            // at its parent.
            string? exeAncestor = exeDir is null
                || exeDir.Length == 0
                ? null
                : Path.GetDirectoryName(exeDir);
            while (exeAncestor is not null
                && Directory.Exists(exeAncestor))
            {
                string? f = Finding(exeAncestor, true,
                    judgeGroupRead: false, judgeOwner: true,
                    replacementOnly: true);
                string? named = f switch
                {
                    "write-others" =>
                        "exe-ancestor-write-others",
                    "foreign-owner" =>
                        "exe-ancestor-foreign-owner",
                    "owner-unreadable" =>
                        "exe-ancestor-owner-unreadable",
                    "null-dacl" => "exe-ancestor-null-dacl",
                    "acl-unreadable" =>
                        "exe-ancestor-acl-unreadable",
                    _ => f,
                };
                if (named is not null
                    && Apply(exeAncestor, named)) return;
                string? up = Path.GetDirectoryName(
                    exeAncestor);
                if (up is null || up == exeAncestor) break;
                exeAncestor = up;
            }
            string? exePath = Environment.ProcessPath;
            if (exePath is not null && File.Exists(exePath))
            {
                string? f = Finding(exePath, false,
                    judgeGroupRead: false, judgeOwner: true);
                string? named = f switch
                {
                    "write-others" => "exe-write-others",
                    "foreign-owner" => "exe-foreign-owner",
                    "null-dacl" => "exe-null-dacl",
                    "acl-unreadable" => "exe-acl-unreadable",
                    _ => f,
                };
                if (named is not null
                    && Apply(exePath, named)) return;
            }
        }
        catch
        {
            // The check itself failed: warn precisely and
            // keep working rather than a misleading lock;
            // DPAPI still guards every byte read.
            DataDirWarning ??= "acl-unreadable";
        }
    }

    private void ApplyRuntime()
    {
        const long cap = 7L * 24 * 3600 * 1000;
        foreach (var s in Data.Sessions)
        {
            if (!State.Sessions.TryGetValue(
                    Validation.NormalizedIdKey(s.Id),
                    out var rt)) continue;
            s.FocusElapsedMs = Math.Clamp(rt.FocusElapsedMs, 0, cap);
            s.BlockFocusMs = Math.Clamp(rt.BlockFocusMs, 0, cap);
            s.PauseElapsedMs = Math.Clamp(rt.PauseElapsedMs, 0, cap);
            s.BreakElapsedMs = Math.Clamp(rt.BreakElapsedMs, 0, cap);
        }
    }

    private void SyncRuntime()
    {
        // Runtime for live/nearby sessions only: history alone can
        // never grow app-state past its load cap and quarantine
        // every launch.
        State.PruneRuntime(Data.Sessions, Time.NowMs());
        long weekMs = 7L * 24 * 3600 * 1000;
        long now = Time.NowMs();
        foreach (var s in Data.Sessions)
        {
            bool nearby = s.IsLive
                || (s.State == SessionState.Scheduled
                    && s.PlannedStart >= now - weekMs
                    && s.PlannedStart <= now + weekMs)
                || (s.IsTerminal && s.EndedAt is { } ended
                    && ended >= now - weekMs);
            if (!nearby) continue;
            var rt = Runtime(s.Id);
            rt.FocusElapsedMs = s.FocusElapsedMs;
            rt.BlockFocusMs = s.BlockFocusMs;
            rt.PauseElapsedMs = s.PauseElapsedMs;
            rt.BreakElapsedMs = s.BreakElapsedMs;
        }
        State.PruneRuntime(Data.Sessions, now);
    }

    /// <summary>Explicit acknowledgement of the anchor warning. The
    /// acknowledgement is recorded and saved first; the gate lifts only
    /// after that save succeeds. On failure the event is withdrawn, the
    /// gate stays, and false is returned.</summary>
    public bool AcknowledgeAnchor()
    {
        if (!AnchorGatePending) return true;
        if (ReadOnly || SuppressShutdownSave) return false;
        // Acknowledgement seals an anchor mismatch over a
        // verified chain only. A broken chain itself is
        // never sealed over: the ack would wash the break.
        if (!IntegrityLog.Verify(Data.Events).Ok)
        {
            LastSaveError = "anchor-ack-chain-broken";
            return false;
        }
        lock (_saveLock)
        {
            _saveGate.Invalidate();
            int gen = _saveGate.Current;
            _pendingSave = null;
            _cloneGeneration++;
            var ev = Log(EventTypes.ManualEdit, null,
                "anchor_acknowledged=mismatch");
            if (ev is null)
            {
                // At the event ceiling no log line fits, but the
                // acknowledgement is documented inside the anchor
                // record itself and survives every later rewrite.
                AnchorAckDocumentedWithoutLog = true;
                LastSaveError = "anchor-ack-at-event-ceiling";
            }
            bool saved = false;
            try
            {
                Directory.CreateDirectory(Dir);
                // The document saves FIRST with a pending-ack
                // anchor; the acknowledgement commits only
                // after that save succeeds. A failed save or a
                // crash between them leaves no effective ack
                // and the gate stands (unified).
                _docStore.Save(Data, commitAnchor: false);
                saved = true;
                string docHash = Data.Events.Count > 0
                    ? Data.Events[^1].Hash : IntegrityLog.GenesisHash;
                _docStore.RecordAnchorAcknowledgement(
                    Data.Events.Count, docHash,
                    _anchorCount, _anchorHash, Time.NowMs());
            }
            catch
            {
                // Withdraw the event only when nothing landed;
                // a landed document keeps its ack event and the
                // gate stays until the ack commits.
                if (!saved && ev is not null) Data.Events.Remove(ev);
                _saveGate.RecordCompletion(gen, saved);
                return false;
            }
            _saveGate.RecordCompletion(gen, true);
            AnchorGatePending = false;
            // A successful ack clears the ceiling error it
            // set on the way: no stale save-failed notice
 // After the gate lifts.
            LastSaveError = null;
            ConvertPendingExits();
            try { SaveAppState(); }
            catch (Exception ex) { LastSaveError = ex.GetType().Name; }
            return true;
        }
    }

    /// <summary>Closed sessions with no banked focus on this device
    /// (e.g. just imported) get a display/report figure from the recorded
    /// wall interval; completion never uses it. An open pause/break
    /// counts the full wall interval since it began — sleep and time
    /// with the app closed included — never less than what was banked.</summary>
    private void BackfillMonotonicAccounting()
    {
        long now = Time.NowMs();
        const long cap = 7L * 24 * 3600 * 1000;
        foreach (var s in Data.Sessions)
        {
            if (s.IsTerminal && s.FocusElapsedMs == 0
                && s.StartedAt is not null && s.EndedAt is not null)
            {
                double mins = (s.EndedAt.Value - s.StartedAt.Value) / 60000.0
                    - s.PauseMinutesTotal - s.BreakMinutesTotal;
                s.FocusElapsedMs = (long)(Math.Clamp(mins, 0, s.PlannedMinutes) * 60000);
                s.BlockFocusMs = s.FocusElapsedMs;
            }
            if (s.State == SessionState.Paused && s.PauseStartedAt is not null)
                s.PauseElapsedMs = Math.Max(s.PauseElapsedMs,
                    Math.Clamp(now - s.PauseStartedAt.Value, 0, cap));
            if (s.State == SessionState.Break && s.BreakStartedAt is not null)
                s.BreakElapsedMs = Math.Max(s.BreakElapsedMs,
                    Math.Clamp(now - s.BreakStartedAt.Value, 0, cap));
        }
    }

    /// <summary>Persists data + anchor + app-state. Validation,
    /// exact byte counting, serialization, encryption and file IO
    /// run off the UI thread against a deep-copy snapshot; only the
    /// clone happens on the calling thread. The document writes
    /// first, then app-state: a failure between them is reported
    /// as a partial (document-only) save, never as success or as a
    /// clean rollback. In gated mode this writes nothing.</summary>
    private readonly object _saveLock = new();
    private readonly SaveGenerationGate _saveGate = new();
    private int _cacheGeneration;
    private int _appStateGeneration;
    private bool _saveInFlight;
    private (DocumentClone.BackgroundCapture Capture,
        AppState State, int Gen, int CloneGen)? _pendingSave;
    private int _cloneGeneration;

    public bool Save(bool allowWhileSuppressed = false) =>
        SaveDetailed(allowWhileSuppressed)
            == SaveOutcome.Complete;

    public SaveOutcome SaveDetailed(
        bool allowWhileSuppressed = false)
    {
        if (Gated || (SuppressShutdownSave
                && !allowWhileSuppressed))
        {
            LastSaveOutcome = SaveOutcome.Gated;
            return LastSaveOutcome;
        }
        // Capture by reference on this thread; the deep clone
        // finishes in the background in chunks, exactly as
        // SaveSoon does — an explicit save never deep-copies
        // a ceiling-sized document on the UI thread, and a
        // failure is reported as an outcome, never thrown
        // into the UI.
        try
        {
            SyncRuntime();
            State.PruneExpiredCodes(Data.ExitRequests);
            var capture = DocumentClone.CaptureForBackground(Data);
            var stateSnapshot = State.Clone();
            int gen, cloneGen;
            lock (_saveLock)
            {
                gen = _saveGate.Next();
                _pendingSave = null;
                cloneGen = ++_cloneGeneration;
            }
            var task = System.Threading.Tasks.Task.Run(() =>
            {
                var doc = DocumentClone.CloneChunked(capture,
                    () =>
                    {
                        lock (_saveLock)
                            return cloneGen == _cloneGeneration;
                    });
                return doc is null
                    ? SaveOutcome.Failed
                    : SaveSnapshot(doc, stateSnapshot, gen,
                        allowWhileSuppressed);
            });
            WaitOffUi(task);
            LastSaveOutcome = task.Result;
        }
        catch (Exception ex)
        {
            LastSaveError = ex.GetType().Name;
            LastSaveOutcome = SaveOutcome.Failed;
        }
        return LastSaveOutcome;
    }

    /// <summary>Waits for background work without freezing the UI:
    /// on the dispatcher thread a nested frame pumps messages
    /// until the save lands; elsewhere a plain wait.</summary>
    private static void WaitOffUi(System.Threading.Tasks.Task task)
    {
        // FromThread, never CurrentDispatcher: the latter
        // creates a dispatcher for a background thread.
        var dispatcher = System.Windows.Threading.Dispatcher
            .FromThread(System.Threading.Thread.CurrentThread);
        if (dispatcher is not null
            && !dispatcher.HasShutdownStarted
            && !dispatcher.HasShutdownFinished)
        {
            var frame = new System.Windows.Threading.DispatcherFrame();
            task.ContinueWith(_ => frame.Continue = false,
                System.Threading.Tasks.TaskScheduler.Default);
            System.Windows.Threading.Dispatcher.PushFrame(frame);
        }
        else task.Wait();
    }

    private SaveOutcome SaveSnapshot(
        DataDocument doc, AppState state, int gen,
        bool allowWhileSuppressed = false)
    {
        SaveOutcome Finish(SaveOutcome outcome)
        {
            // Completion is recorded inside the save lock
            // (reentrant when already held): a newer snapshot
            // can never slip its write between this write and
            // its completion record and then be overwritten
            // by this older one. Only a complete save covers
            // older snapshots.
            lock (_saveLock)
                _saveGate.RecordCompletion(gen,
                    outcome == SaveOutcome.Complete);
            return outcome;
        }
        try
        {
            DocumentBounds.ValidateLocal(doc);
        }
        catch (Exception ex)
        {
            LastSaveError = ex.GetType().Name;
            return Finish(SaveOutcome.Failed);
        }
        long exactBytes = DocumentBounds.EstimatedJsonBytes(doc);
        // The size cache updates only for the newest
        // generation: an older snapshot finishing late must
        // not rewind it.
        lock (_saveLock)
        {
            if (gen >= _cacheGeneration)
            {
                _cacheGeneration = gen;
                CachedJsonBytes = exactBytes;
                GrowthWarning = DocumentBounds.GrowthWarning(
                    doc, exactBytes);
            }
        }
        if (exactBytes > DocumentBounds.MaxDocumentJsonBytes)
        {
            LastSaveError = "document-too-large";
            return Finish(SaveOutcome.Failed);
        }
        // App-state never silently exceeds its load cap, and
        // a trim that cannot fit is never written as-is: the
        // document still lands (with any expired-code
        // invalidations the trim made), app-state is reported
        // as the partial half.
        bool stateFits = state.TrimSerializedTo(
            900_000, doc.Sessions, doc.ExitRequests);
        string json = DocumentJson.Serialize(doc);
        byte[] stateJson = stateFits
            ? JsonSerializer.SerializeToUtf8Bytes(state)
            : Array.Empty<byte>();
        int events = doc.Events.Count;
        string hash = doc.Events.Count > 0
            ? doc.Events[^1].Hash : IntegrityLog.GenesisHash;
        lock (_saveLock)
        {
            // Covered by a newer successful snapshot (explicit
            // save inside the reentrant dispatcher pump): this
            // content already landed, report success. Stale
            // past an invalidation barrier: fail.
            if (_saveGate.CoveredByNewerSuccess(gen))
            {
                CryptographicOperations.ZeroMemory(stateJson);
                // Covered success is success: a stale error
                // from an older attempt must not stand.
                LastSaveError = null;
                return SaveOutcome.Complete;
            }
            if (_saveGate.IsStale(gen)
                || _saveGate.DocumentCoveredByNewer(gen))
            {
                // Blocked only by an invalidation barrier or
                // a newer landed document. A newer failure
                // alone never blocks this older valid save.
                CryptographicOperations.ZeroMemory(stateJson);
                return Finish(SaveOutcome.Failed);
            }
            // Suppress is checked inside Store at write
            // time, under the save lock: a snapshot queued
            // before the update handoff cannot land after
            // it. Only an explicit allow (the pre-update
            // save itself) writes while suppressed.
            if (SuppressShutdownSave && !allowWhileSuppressed)
            {
                CryptographicOperations.ZeroMemory(stateJson);
                return Finish(SaveOutcome.Gated);
            }
            try
            {
                Directory.CreateDirectory(Dir);
                _docStore.SaveSerialized(json, events, hash);
            }
            catch (Exception ex)
            {
                LastSaveError = ex.GetType().Name;
                CryptographicOperations.ZeroMemory(stateJson);
                return Finish(SaveOutcome.Failed);
            }
            _saveGate.RecordDocumentLanded(gen);
            if (!stateFits)
            {
                LastSaveError = "partial-save:app-state-too-large";
                return Finish(SaveOutcome.DocumentOnly);
            }
            try
            {
                // Skip app-state only when a newer app-state
                // write actually landed and covers this
                // snapshot. A newer attempt that threw covers
                // nothing, so this snapshot writes its own
                // and never false-reports complete.
                if (SuppressShutdownSave
                    && !allowWhileSuppressed)
                {
                    LastSaveError = "partial-save:suppressed";
                    return Finish(SaveOutcome.DocumentOnly);
                }
                if (!_saveGate.AppStateCoveredByNewer(gen))
                {
                    byte[] cipher = Dpapi.Protect(stateJson,
                        "DjnProctor app-state");
                    if (cipher.Length > 1024 * 1024)
                        throw new InvalidDataException(
                            "app-state past load cap");
                    AtomicFile.WriteNoFollow(AppStateFile, cipher);
                    _appStateGeneration = gen;
                    _saveGate.RecordAppStateLanded(gen);
                }
            }
            catch (Exception ex)
            {
                // The document landed; app-state did not. Say so.
                LastSaveError = "partial-save:" + ex.GetType().Name;
                return Finish(SaveOutcome.DocumentOnly);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(stateJson);
            }
        }
        LastSaveError = null;
        return Finish(SaveOutcome.Complete);
    }

    /// <summary>Periodic save off the UI thread: only the
    /// small collections deep-clone here and the ceiling-sized
    /// lists copy by reference, so SaveSoon never freezes the
    /// UI at the ceilings. The deep clone finishes in the
    /// background in chunks under a clone generation; a newer
    /// SaveSoon supersedes it between chunks. Validation,
    /// serialization, encryption and writes also run in the
    /// background, coalesced so a newer snapshot wins.</summary>
    private string? _lastSaveSoonFingerprint;

    /// <summary>Cheap change fingerprint for the periodic
    /// save: event tail, session counters, collection sizes.
    /// An unchanged document is not cloned, serialised, or
    /// rewritten every 30 seconds for nothing.</summary>
    private string SaveSoonFingerprint()
    {
        long elapsed = 0;
        foreach (var s in Data.Sessions)
            elapsed += s.FocusElapsedMs + s.BlockFocusMs
                + s.PauseElapsedMs
                + s.BreakElapsedMs + s.DistractionAttempts;
        // Domains by content (a same-count swap must save)
        // and the declined-update tag, hashed so the
        // fingerprint stays small at the domain ceiling.
        string domainsHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(
                string.Join("\n", State.HostsAppliedDomains
                    .OrderBy(d => d,
                        StringComparer.OrdinalIgnoreCase)))))
            .ToLowerInvariant();
        string HashOf(string value) => Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(value)))
            .ToLowerInvariant();
        return string.Join("|",
            Data.Events.Count,
            Data.Events.Count > 0 ? Data.Events[^1].Hash : "",
            Data.Sessions.Count, Data.Areas.Count,
            Data.Templates.Count, Data.ScheduleRules.Count,
            Data.ExitRequests.Count, elapsed,
            domainsHash, State.UpdateDeclinedTag,
            State.ToastRecorded, State.HostsBlocking,
            State.WasRunning,
            HashOf(string.Join("\n", State.ExpiredExitCodeIds)),
            HashOf(State.HostsToken),
            HashOf(State.AiConsentBinding),
            State.CodeRequestId, State.CodeMonoUntilTickMs,
            State.CodeSetWallMs, State.CodeSetMonoMs,
            HashOf(State.CodeBootId),
            State.CooldownSessionId,
            State.CooldownMonoUntilTickMs,
            State.CooldownRejections,
            State.CooldownSetWallMs, State.CooldownSetMonoMs,
            HashOf(State.CooldownBootId),
            State.Onboarded, HashOf(State.UpdateRepo),
            State.ToastOriginalPresent,
            State.ToastOriginalValue,
            // Reminder flags and runtime shape, hashed:
            // a reminder sent or a runtime entry added is
            // a change the periodic save must not dedupe.
            HashOf(string.Join("\n", State.Sessions
                .OrderBy(kv => kv.Key,
                    StringComparer.Ordinal)
                .Select(kv => kv.Key + ":"
                    + (kv.Value.Reminder10Sent ? "1" : "0")
                    + (kv.Value.Reminder0Sent ? "1" : "0")
                    + (kv.Value.Reminder5Sent ? "1" : "0")
                    + (kv.Value.Reminder15Sent ? "1" : "0")))),
            // Document shape beyond counts: settings and
            // session states, so a state flip with no new
            // event still saves periodically.
            HashOf(string.Join("|",
                Data.Settings.Language ?? "",
                Data.Settings.AiProvider?.ToString() ?? "",
                Data.Settings.AiModel ?? "",
                Data.Settings.StrongerLock,
                Data.Settings.DndDuringSession)),
            HashOf(string.Join("\n", Data.Sessions
                .Select(s => s.Id + ":" + (int)s.State
                    + ":" + s.PauseCount + ":"
                    + s.BreakCount))));
    }

    /// <summary>Mutation-driven calls always queue (the
    /// caller knows something changed; a same-count edit is
    /// invisible to the fingerprint). Only the periodic tick
    /// passes <paramref name="periodic"/> and dedupes on the
    /// fingerprint.</summary>
    public void SaveSoon(bool periodic = false)
    {
        if (Gated || SuppressShutdownSave) return;
        string fingerprint = SaveSoonFingerprint();
        if (periodic
            && fingerprint == _lastSaveSoonFingerprint
            && LastSaveError is null)
            return;
        _lastSaveSoonFingerprint = fingerprint;
        SyncRuntime();
        State.PruneExpiredCodes(Data.ExitRequests);
        var capture = DocumentClone.CaptureForBackground(Data);
        var stateSnapshot = State.Clone();
        lock (_saveLock)
        {
            _pendingSave = (capture, stateSnapshot,
                _saveGate.Next(), ++_cloneGeneration);
            if (_saveInFlight) return;
            _saveInFlight = true;
        }
        System.Threading.Tasks.Task.Run(BackgroundSaveLoop);
    }

    private void BackgroundSaveLoop()
    {
        // The loop never dies silently: any failure is
        // recorded for the UI to surface, the in-flight flag
        // always releases, and the next SaveSoon retries.
        while (true)
        {
            (DocumentClone.BackgroundCapture Capture,
                AppState State, int Gen, int CloneGen) job;
            lock (_saveLock)
            {
                if (_pendingSave is null)
                { _saveInFlight = false; return; }
                job = _pendingSave.Value;
                _pendingSave = null;
            }
            try
            {
                var doc = DocumentClone.CloneChunked(job.Capture,
                    () =>
                    {
                        lock (_saveLock)
                            return job.CloneGen == _cloneGeneration
                                && _pendingSave is null;
                    });
                if (doc is null) continue; // superseded mid-clone
                LastSaveOutcome = SaveSnapshot(
                    doc, job.State, job.Gen);
                if (LastSaveOutcome == SaveOutcome.Failed)
                    _lastSaveSoonFingerprint = null;
            }
            catch (Exception ex)
            {
                LastSaveError = "background-save:"
                    + ex.GetType().Name;
                LastSaveOutcome = SaveOutcome.Failed;
                _lastSaveSoonFingerprint = null;
            }
        }
    }

    /// <summary>Replaces all data with an imported backup. Refused
    /// during a live session and explicitly refused while the anchor
    /// gate is pending (never a false success). Allowed as the explicit
    /// choice that ends read-only quarantine mode. The AI key is deleted
    /// only after the imported document has saved successfully; on any
    /// failure the previous data is restored untouched.</summary>
    public bool ReplaceAll(DataDocument doc, bool allowStrongerLock = false)
    {
        // Broken chain + anchor gate has an explicit exit
        // Import/fresh start after quarantine.
        // Anchor gate alone still refuses (acknowledge it).
        bool brokenChainExit = AnchorGatePending && ChainBroken;
        if ((AnchorGatePending && !brokenChainExit)
            || FutureVersion
            || DataDirSuspicious || SuppressShutdownSave)
            return false;
        // Live-session refusal before any quarantine: a
        // refused import moves nothing.
        if (LiveSessionGuard.CheckImport(Data, _log, Time.NowMs()) is not null)
        {
            Save();
            return false;
        }
        // In-flight AI advice/exit sends cancel before any
        // state is cleared: a reply built on the old consent
        // and key must not land in the imported record.
        CancelAiSendsForUnlink();
        // The explicit choice that ends quarantine: the
        // corrupt copies move aside untouched only after
        // the journal below records their planned targets.
        // A kill before the journal moves nothing; a kill
        // during/after the move is decided by the journal,
        // never a silent fresh document over old state.
        IReadOnlyList<string> quarantinedNow =
            Array.Empty<string>();
        IReadOnlyList<string> plannedQuarantine =
            Array.Empty<string>();
        long quarantineAtMs = Time.NowMs();
        var oldData = Data;
        var oldLog = _log;
        bool oldChainBroken = ChainBroken;
        bool oldReadOnly = ReadOnly;
        bool oldAnchorGate = AnchorGatePending;
        AnchorGatePending = false;
        var oldStateJson = JsonSerializer.Serialize(State);
        DocumentBounds.SanitizeImported(doc, allowStrongerLock);
        Data = doc;
        _log = new IntegrityLog(Data.Events);
        ChainBroken = !IntegrityLog.Verify(Data.Events).Ok;
        ResetDeviceStateForReplace(keepHostsApplied: true);
        ReadOnly = false;
        Log(EventTypes.DataImported, null, "");
        if ((ReadOnly || brokenChainExit) && _docStore.Exists)
            plannedQuarantine =
                _docStore.PlanQuarantine(quarantineAtMs);
        // The journal lands before any file moves — the
        // quarantine move included: a kill between the
        // cleared-state save and the document save, or
        // during the quarantine itself, is decided on
        // load by the document actually on disk and the
        // planned targets it names. Without a journal
        // nothing moves at all.
        if (!WriteReplaceJournal(oldStateJson, oldData,
                plannedQuarantine))
        {
            Data = oldData; _log = oldLog;
            ChainBroken = oldChainBroken;
            ReadOnly = oldReadOnly;
            AnchorGatePending = oldAnchorGate;
            State = JsonSerializer.Deserialize<AppState>(
                    oldStateJson) ?? new AppState();
            AiGate.ResetAfterLink();
            return false;
        }
        if (plannedQuarantine.Count > 0)
        {
            quarantinedNow = _docStore.QuarantineCorrupt(
                quarantineAtMs, plannedQuarantine);
            QuarantinedFiles = quarantinedNow;
            if (!quarantinedNow.SequenceEqual(plannedQuarantine)
                && !WriteReplaceJournal(oldStateJson, oldData,
                    quarantinedNow))
            {
                // The actual targets could not be journalled:
                // put the evidence back and stand on the old
                // gate rather than move on unrecorded.
                _docStore.RestoreQuarantined(quarantinedNow);
                Data = oldData; _log = oldLog;
                ChainBroken = oldChainBroken;
                ReadOnly = oldReadOnly;
                AnchorGatePending = oldAnchorGate;
                State = JsonSerializer.Deserialize<AppState>(
                        oldStateJson) ?? new AppState();
                if (SaveAppStateForced())
                    DeleteReplaceJournal();
                AiGate.ResetAfterLink();
                return false;
            }
        }
        // The cleared device state lands BEFORE the imported
        // document: a kill between the two saves then leaves
        // cleared state over the old document, which the
        // journal repairs to the old state on load; the
        // old cooldown/runtime never stands over the
        // imported document.
        SaveAppState();
        var outcome = SaveDetailed();
        if (outcome == SaveOutcome.DocumentOnly)
        {
            // The imported document is on disk; only app-state
            // lagged. That is not a rollback: keep the import,
            // report the partial save, and retry app-state.
            // The journal stands until the cleared state
            // actually lands.
            LastSaveError = "partial-save:app-state";
            if (SaveAppState())
                DeleteReplaceJournal();
        }
        else if (outcome != SaveOutcome.Complete)
        {
            // Nothing landed: restore the old document and
            // device state in memory AND on disk, past the
            // read-only gate the rollback restores; the
            // journal is deleted only once the old state
            // is back on disk.
            Data = oldData; _log = oldLog; ChainBroken = oldChainBroken;
            ReadOnly = oldReadOnly;
            AnchorGatePending = oldAnchorGate;
            State = JsonSerializer.Deserialize<AppState>(oldStateJson)
                ?? new AppState();
            if (quarantinedNow.Count > 0)
                // The corrupt copies go back to their names;
                // the placeholder document is never saved
                // over them.
                _docStore.RestoreQuarantined(quarantinedNow);
            bool stateBack = SaveAppStateForced();
            if (!stateBack && quarantinedNow.Count == 0
                && !oldReadOnly && !oldAnchorGate && !Save())
                ReloadFromDisk();
            else if (stateBack)
                DeleteReplaceJournal();
            // Rolled back: the old link stands, sends may go on.
            AiGate.ResetAfterLink();
            return false;
        }
        else DeleteReplaceJournal();
        // The key is bound to the old consent binding, which the
        // import cleared, so it cannot be sent even if deletion
        // fails; deletion is verified and failure is reported.
        if (!DeleteAiKey())
            LastSaveError = "ai-key-delete-failed";
        return true;
    }

    /// <summary>Explicit fresh start after quarantine. The quarantined
    /// corrupt files stay where they are; this only ends read-only mode,
    /// and only once the fresh document has saved.</summary>
    public bool StartFreshAfterQuarantine()
    {
        bool brokenChainExit = AnchorGatePending && ChainBroken;
        if ((!ReadOnly && !brokenChainExit)
            || (AnchorGatePending && !brokenChainExit)
            || FutureVersion
            || DataDirSuspicious || SuppressShutdownSave)
            return false;
        CancelAiSendsForUnlink();
        // Planned only: nothing moves before the journal.
        IReadOnlyList<string> quarantinedNow =
            Array.Empty<string>();
        IReadOnlyList<string> plannedQuarantine =
            Array.Empty<string>();
        long quarantineAtMs = Time.NowMs();
        var oldData = Data; var oldLog = _log; bool oldChain = ChainBroken;
        bool oldAnchorGate = AnchorGatePending;
        bool oldReadOnly = ReadOnly;
        var oldStateJson = JsonSerializer.Serialize(State);
        Data = new DataDocument();
        _log = new IntegrityLog(Data.Events);
        ChainBroken = false;
        ResetDeviceStateForReplace(keepHostsApplied: true);
        ReadOnly = false;
        AnchorGatePending = false;
        Log(EventTypes.ManualEdit, null, "kind=fresh_start");
        if (_docStore.Exists)
            plannedQuarantine =
                _docStore.PlanQuarantine(quarantineAtMs);
        // Journal first, quarantine second, as on import:
        // a kill at any step is decided by the journal —
        // the gate reopens with its evidence restored, or
        // the fresh document stands with cleared state;
        // never a silent fresh start over old app-state.
        if (!WriteReplaceJournal(oldStateJson, oldData,
                plannedQuarantine))
        {
            Data = oldData; _log = oldLog;
            ChainBroken = oldChain;
            ReadOnly = oldReadOnly;
            AnchorGatePending = oldAnchorGate;
            State = JsonSerializer.Deserialize<AppState>(
                    oldStateJson) ?? new AppState();
            AiGate.ResetAfterLink();
            return false;
        }
        if (plannedQuarantine.Count > 0)
        {
            quarantinedNow = _docStore.QuarantineCorrupt(
                quarantineAtMs, plannedQuarantine);
            QuarantinedFiles = quarantinedNow;
            if (!quarantinedNow.SequenceEqual(plannedQuarantine)
                && !WriteReplaceJournal(oldStateJson, oldData,
                    quarantinedNow))
            {
                _docStore.RestoreQuarantined(quarantinedNow);
                Data = oldData; _log = oldLog;
                ChainBroken = oldChain;
                ReadOnly = oldReadOnly;
                AnchorGatePending = oldAnchorGate;
                State = JsonSerializer.Deserialize<AppState>(
                        oldStateJson) ?? new AppState();
                if (SaveAppStateForced())
                    DeleteReplaceJournal();
                AiGate.ResetAfterLink();
                return false;
            }
        }
        // Cleared state first, as on import: a kill between
        // the saves is decided by the journal on load.
        SaveAppState();
        var outcome = SaveDetailed();
        if (outcome == SaveOutcome.DocumentOnly)
        {
            // The fresh document landed; only app-state
            // lagged. Keep the fresh start, report the
            // partial save, and retry app-state; the
            // journal stands until the cleared state lands.
            LastSaveError = "partial-save:app-state";
            if (SaveAppState())
                DeleteReplaceJournal();
        }
        else if (outcome != SaveOutcome.Complete)
        {
            Data = oldData; _log = oldLog; ChainBroken = oldChain;
            State = JsonSerializer.Deserialize<AppState>(oldStateJson)
                ?? new AppState();
            ReadOnly = oldReadOnly;
            AnchorGatePending = oldAnchorGate;
            if (quarantinedNow.Count > 0)
                _docStore.RestoreQuarantined(quarantinedNow);
            // The old state goes back on disk past the
            // restored read-only gate; without that the
            // cleared state would stand over the restored
            // corrupt copies and the rollback would be a
            // claim, not a fact.
            if (SaveAppStateForced())
                DeleteReplaceJournal();
            AiGate.ResetAfterLink();
            return false;
        }
        else DeleteReplaceJournal();
        // A fresh start is fresh: the old AI key does not carry
        // over, and its deletion is verified and reported.
        if (!DeleteAiKey())
            LastSaveError = "ai-key-delete-failed";
        return true;
    }


    // ---- replace-all journal: cleared state and the new
    // document are two files; the journal lands before
    // either moves so a kill between them is decided on
    // load by the document actually on disk, never by
    // whichever half happened to land. ----
    private sealed class ReplaceJournalRecord
    {
        public string OldStateJson { get; set; } = "";
        public string ClearedStateJson { get; set; } = "";
        public int OldEvents { get; set; }
        public string OldHash { get; set; } = "";
        public int NewEvents { get; set; }
        public string NewHash { get; set; } = "";
        public List<string> Quarantined { get; set; } = new();
        public List<string> OldExpiredIds { get; set; } = new();
        public string OldCooldownSessionId { get; set; } = "";
        public string OldCodeRequestId { get; set; } = "";
    }

    private bool WriteReplaceJournal(
        string oldStateJson, DataDocument oldData,
        IReadOnlyList<string> quarantinedNow)
    {
        try
        {
            var oldState = JsonSerializer
                .Deserialize<AppState>(oldStateJson)
                ?? new AppState();
            var (oldEvents, oldHash) =
                ReplaceJournal.Fingerprint(oldData);
            var (newEvents, newHash) =
                ReplaceJournal.Fingerprint(Data);
            var record = new ReplaceJournalRecord
            {
                OldStateJson = oldStateJson,
                ClearedStateJson = JsonSerializer.Serialize(State),
                OldEvents = oldEvents,
                OldHash = oldHash,
                NewEvents = newEvents,
                NewHash = newHash,
                Quarantined = quarantinedNow.ToList(),
                OldExpiredIds = oldState.ExpiredExitCodeIds
                    .Select(Validation.NormalizedIdKey).ToList(),
                OldCooldownSessionId =
                    oldState.CooldownSessionId,
                OldCodeRequestId = oldState.CodeRequestId,
            };
            byte[] plain = JsonSerializer
                .SerializeToUtf8Bytes(record);
            try
            {
                AtomicFile.WriteNoFollow(ReplaceJournalFile,
                    Dpapi.Protect(plain,
                        "DjnProctor replace-journal"));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }
            return true;
        }
        catch (Exception ex)
        {
            LastSaveError = "replace-journal:"
                + ex.GetType().Name;
            return false;
        }
    }

    private bool DeleteReplaceJournal()
    {
        try
        {
            if (File.Exists(ReplaceJournalFile))
                File.Delete(ReplaceJournalFile);
            return !File.Exists(ReplaceJournalFile);
        }
        catch { return false; }
    }

    /// <summary>Writes app-state past the read-only/anchor
    /// gate for journal recovery and rollback only: the
    /// state being restored belongs to the document that
    /// actually stands. Never past a suspicious directory
    /// or a future version.</summary>
    private bool SaveAppStateForced()
    {
        if (DataDirSuspicious || FutureVersion
            || SuppressShutdownSave)
            return false;
        try
        {
            lock (_saveLock)
            {
                int gen = _saveGate.Next();
                SaveAppStateInternal();
                _appStateGeneration = gen;
                _saveGate.RecordAppStateLanded(gen);
                if (_pendingSave is { } pending)
                    _pendingSave = pending with
                    { State = State.Clone() };
            }
            return true;
        }
        catch (Exception ex)
        {
            LastSaveError = "app-state:" + ex.GetType().Name;
            return false;
        }
    }

    private bool StateHasOldSecrets(
        ReplaceJournalRecord record)
    {
        var expired = new HashSet<string>(
            State.ExpiredExitCodeIds.Select(
                Validation.NormalizedIdKey));
        return record.OldExpiredIds.Any(expired.Contains)
            || (record.OldCooldownSessionId.Length > 0
                && Validation.NormalizedIdKey(
                        State.CooldownSessionId)
                    == Validation.NormalizedIdKey(
                        record.OldCooldownSessionId))
            || (record.OldCodeRequestId.Length > 0
                && Validation.NormalizedIdKey(
                        State.CodeRequestId)
                    == Validation.NormalizedIdKey(
                        record.OldCodeRequestId));
    }

    /// <summary>Decides a leftover replace journal against
    /// the document that actually loaded. Returns true
    /// when quarantined copies were restored and the
    /// caller must reload the document.</summary>
    private bool RecoverReplaceJournal(bool documentPresent)
    {
        if (DataDirSuspicious || FutureVersion
            || !File.Exists(ReplaceJournalFile))
            return false;
        ReplaceJournalRecord? record;
        try
        {
            var json = Dpapi.Unprotect(
                AtomicFile.ReadAllBytesCapped(
                    ReplaceJournalFile, 2 * 1024 * 1024));
            record = JsonSerializer
                .Deserialize<ReplaceJournalRecord>(json);
            if (record is null) throw new InvalidDataException();
        }
        catch
        {
            // An unreadable journal decides nothing: strip
            // the secrets that must never revive over an
            // unknown document and say so.
            ResetDeviceStateForReplace(keepHostsApplied: true);
            SaveAppStateForced();
            DeleteReplaceJournal();
            LoadWarning ??= "replace-journal-unreadable";
            return false;
        }
        var decision = ReplaceJournal.Decide(
            documentPresent,
            documentPresent && ReplaceJournal.Matches(
                Data, record.OldEvents, record.OldHash),
            documentPresent && ReplaceJournal.Matches(
                Data, record.NewEvents, record.NewHash),
            StateHasOldSecrets(record),
            record.Quarantined.Count > 0);
        bool done = true;
        bool reload = false;
        switch (decision)
        {
            case ReplaceJournal.Decision.WriteOldState:
                State = JsonSerializer.Deserialize<AppState>(
                        record.OldStateJson) ?? new AppState();
                done = SaveAppStateForced();
                break;
            case ReplaceJournal.Decision.WriteClearedState:
            case ReplaceJournal.Decision
                .WriteClearedStateNoDocument:
                State = JsonSerializer.Deserialize<AppState>(
                        record.ClearedStateJson) ?? new AppState();
                done = SaveAppStateForced();
                break;
            case ReplaceJournal.Decision
                .RestoreQuarantinedAndOldState:
                _docStore.RestoreQuarantined(
                    record.Quarantined);
                State = JsonSerializer.Deserialize<AppState>(
                        record.OldStateJson) ?? new AppState();
                done = SaveAppStateForced();
                reload = true;
                break;
            case ReplaceJournal.Decision
                .StripSecretsFromCurrentState:
                ResetDeviceStateForReplace(
                    keepHostsApplied: true);
                done = SaveAppStateForced();
                break;
            case ReplaceJournal.Decision.KeepCurrentState:
                break;
        }
        // The journal is deleted only once the decided
        // state is on disk; a failed write keeps it for
        // the next launch instead of claiming recovery.
        if (done && !DeleteReplaceJournal())
            LoadWarning ??= "replace-journal-delete-failed";
        if (!done)
            LoadWarning ??= "replace-journal-recovery-failed";
        return reload;
    }

    /// <summary>Device state that must not leak across an import or a
    /// fresh start: session runtime, AI consent binding, expired-code
    /// and cooldown records. The toast restore record stays (a restore
    /// is still owed) and hosts-applied domains stay only when asked,
    /// so the caller can remove the exact section afterwards.</summary>
    private void ResetDeviceStateForReplace(bool keepHostsApplied = false)
    {
        State.Sessions = new Dictionary<string, SessionRuntime>();
        if (!keepHostsApplied)
            State.HostsAppliedDomains = new List<string>();
        State.AiConsentBinding = "";
        State.ExpiredExitCodeIds = new List<string>();
        State.CooldownSessionId = "";
        State.CooldownMonoUntilTickMs = 0;
        State.CooldownRejections = 0;
        State.CooldownBootMs = 0;
        State.CooldownSetWallMs = 0;
        State.CooldownSetMonoMs = 0;
        State.CooldownBootId = "";
        State.CodeRequestId = "";
        State.CodeMonoUntilTickMs = 0;
        State.CodeBootMs = 0;
        State.CodeSetWallMs = 0;
        State.CodeSetMonoMs = 0;
        State.CodeBootId = "";
        ToastRestoreFailed = false;
    }

    /// <summary>Last-resort honesty after a failed rollback: memory
    /// is rebuilt from whatever is actually on disk.</summary>
    public void ReloadFromDisk()
    {
        var result = _docStore.Load();
        _anchorCount = result.AnchorEventCount;
        _anchorHash = result.AnchorHash ?? IntegrityLog.GenesisHash;
        if (result.AnchorAckAt is not null)
            AnchorAckDocumentedWithoutLog = true;
        if (result.Status == EncryptedDocumentStore.LoadStatus.FutureVersion)
        {
            FutureVersion = true;
            ReadOnly = true;
            LoadWarning = "future-version-readonly";
            return;
        }
        if (result.Document is not null)
        {
            Data = result.Document;
            _log = new IntegrityLog(Data.Events);
            ChainBroken = !IntegrityLog.Verify(Data.Events).Ok;
            ReadOnly = false;
            AnchorGatePending =
                result.Anchor != EncryptedDocumentStore.AnchorStatus.Ok;
        }
        State = LoadAppState();
        if (result.Document is not null)
            State.Sanitize(Time.NowMs(), Data.ExitRequests,
                Data.Sessions);
        else
            State.Sanitize(Time.NowMs());
        ApplyRuntime();
        LoadWarning = "save-rollback-reloaded";
    }

    // ---- live-session guards: refusal is recorded and persisted ----
    private bool Guarded(string? error)
    {
        if (error is null) return true;
        Save();
        return false;
    }
    public bool CanDeleteArea(string areaId) =>
        Guarded(LiveSessionGuard.CheckDeleteArea(Data, areaId, _log, Time.NowMs()));
    public bool CanArchiveArea(string areaId) =>
        Guarded(LiveSessionGuard.CheckArchiveArea(Data, areaId, _log, Time.NowMs()));
    public bool CanEditArea(string areaId) =>
        Guarded(LiveSessionGuard.CheckEditArea(Data, areaId, _log, Time.NowMs()));
    public bool CanEditTemplate(string templateId) =>
        Guarded(LiveSessionGuard.CheckEditTemplate(Data, templateId, _log, Time.NowMs()));
    public bool CanDeleteTemplate(string templateId) =>
        Guarded(LiveSessionGuard.CheckDeleteTemplate(Data, templateId, _log, Time.NowMs()));
    public bool CanChangeBlockerSettings() =>
        Guarded(LiveSessionGuard.CheckBlockerSettings(Data, _log, Time.NowMs()));
    public bool CanImport() =>
        Guarded(LiveSessionGuard.CheckImport(Data, _log, Time.NowMs()));
    public bool CanLinkAi() =>
        Guarded(LiveSessionGuard.CheckAiLink(Data, _log, Time.NowMs()));
    public bool CanUnlinkAi() =>
        Guarded(LiveSessionGuard.CheckAiUnlink(Data, _log, Time.NowMs()));

    // ---- toast-above-lock setting: record original, restore exactly ----
    /// <summary>Sets the Windows "allow toasts above the lock screen" value
    /// to 0 for the session. That is all this setting does; it does not
    /// suppress desktop toasts, and the UI says so.</summary>
    public void SuppressToastsAboveLock()
    {
        if (Gated) return;
        if (!State.ToastRecorded)
        {
            var (status, value) = Native.ReadToastAboveLockValue();
            if (status == Native.RegistryRead.Error)
            {
                // Unknown original: change nothing, so no restore can ever
                // delete a value that was really there.
                ToastRestoreFailed = true;
                return;
            }
            State.ToastRecorded = true;
            State.ToastOriginalPresent = status == Native.RegistryRead.Present;
            State.ToastOriginalValue = value;
            // Record before changing anything; if the record
            // cannot be saved, change nothing — but a session
            // start never breaks over the toast setting.
            if (!SaveAppState())
            {
                // Roll the record back in memory too: a
                // later call must re-read and re-save the
                // original, never skip the record check
                // and write 0 with nothing on disk to
                // restore from after a crash.
                State.ToastRecorded = false;
                State.ToastOriginalPresent = false;
                State.ToastOriginalValue = 0;
                ToastRestoreFailed = true;
                return;
            }
        }
        ToastRestoreFailed = !Native.WriteToastAboveLockValue(0);
    }

    /// <summary>Restores the recorded original value, deleting the registry
    /// value if it was originally absent. Safe to call when nothing is owed.</summary>
    /// <param name="force">Shutdown/logoff: restore the
    /// registry value even while gated, so notifications are
    /// never left stuck; clearing the record may fail gated
    /// and simply retries next launch (idempotent).</param>
    public void RestoreToastsAboveLock(bool force = false)
    {
        if (Gated && !force) return;
        var plan = new ToastRestorePlan(
            State.ToastRecorded, State.ToastOriginalPresent, State.ToastOriginalValue);
        bool ok = plan.Action switch
        {
            "set" => Native.WriteToastAboveLockValue(plan.OriginalValue),
            "delete" => Native.DeleteToastAboveLockValue(),
            _ => true,
        };
        if (!ok)
        {
            // The record stays: a restore is still owed and will be
            // retried, never silently forgotten.
            ToastRestoreFailed = true;
            return;
        }
        ToastRestoreFailed = false;
        State.ToastRecorded = false;
        State.ToastOriginalPresent = false;
        State.ToastOriginalValue = 0;
        SaveAppState();
    }

    /// <summary>Appends to the integrity log, or returns null at
    /// the event ceiling: the action proceeds, the failure is
    /// surfaced, and no existing event is ever handed back as if
    /// it were the new one.</summary>
    public IntegrityEvent? Log(string type, string? sessionId = null,
        string detail = "", long? atMs = null)
    {
        // The reserve table needs the live-session fact: an
        // anchor acknowledgement must not consume the closing
        // slots of a session still running.
        bool live = Data.Sessions.Any(s => s.IsLive);
        if (_log.TryAppend(type, atMs ?? Time.NowMs(), sessionId,
                detail, live))
            return Data.Events[^1];
        LastSaveError = "event-ceiling";
        return null;
    }

    private int _seenExternalMainChanges;
    private int _seenAnchorChanges;
    private readonly List<string> _pendingExternalNotices = new();
    private int _externalNoticesShown;

    /// <summary>Surfaces external data-file/anchor changes
    /// the store detected at save time: each becomes a log
    /// event (manual_edit live_attempt=...) plus a one-time
    /// alert code for the UI, never silence. While gated the
    /// alert still shows once and the event records after
    /// the gate lifts. Returns alert codes to show now.</summary>
    public IReadOnlyList<string> PollExternalChanges()
    {
        while (_seenExternalMainChanges
            < _docStore.ExternalMainChangeCount)
        {
            _seenExternalMainChanges++;
            _pendingExternalNotices.Add("external_data_change");
        }
        while (_seenAnchorChanges < _docStore.AnchorChangeCount)
        {
            _seenAnchorChanges++;
            _pendingExternalNotices.Add("anchor_deleted");
        }
        if (_pendingExternalNotices.Count == 0)
            return Array.Empty<string>();
        var show = _pendingExternalNotices
            .Skip(_externalNoticesShown).ToList();
        _externalNoticesShown = _pendingExternalNotices.Count;
        if (!Gated && !SuppressShutdownSave)
        {
            foreach (string code in _pendingExternalNotices)
                Log(EventTypes.ManualEdit, null,
                    "live_attempt=" + code);
            _pendingExternalNotices.Clear();
            _externalNoticesShown = 0;
            SaveSoon();
        }
        return show;
    }

    public SessionRuntime Runtime(string sessionId)
    {
        string key = Validation.NormalizedIdKey(sessionId);
        if (!State.Sessions.TryGetValue(key, out var rt))
            State.Sessions[key] = rt = new SessionRuntime();
        return rt;
    }

    /// Canonical built-ins plus custom templates. A stored
    /// modified built-in never shadows the canonical one.
    public List<Template> TemplatesAll()
    {
        var all = new List<Template>(BuiltInTemplates.All);
        all.AddRange(Data.Templates.Where(
            t => BuiltInTemplates.ById(t.Id) is null));
        return all;
    }

    // ---- AI key: DPAPI only, bound to the consent binding ----
    // The stored record is {binding, key}: a key written for one
    // destination can never be read back for another, so re-linking
    // writes the new key first and only then activates the new
    // settings — a crash or failed save between the steps leaves a
    // key that does not match the active binding and is never sent.
    public void SetAiKey(string key) => SetAiKey(key, State.AiConsentBinding);

    public void SetAiKey(string key, string binding)
    {
        if (DataDirSuspicious || FutureVersion)
            throw new InvalidOperationException(
                "AI key is never written behind this gate.");
        if (!AiGuard.IsValidApiKey(key))
            throw new ArgumentException("API key contains whitespace or control characters.");
        string record = JsonSerializer.Serialize(
            new Dictionary<string, string>
            {
                ["binding"] = binding ?? "",
                ["key"] = key,
            });
        byte[] plain = Encoding.UTF8.GetBytes(record);
        try { AtomicFile.WriteNoFollow(AiKeyFile,
                Dpapi.Protect(plain, "DjnProctor ai-key")); }
        finally { CryptographicOperations.ZeroMemory(plain); }
        AiKeyCorrupt = false;
        AiKeyDeleteFailed = false;
    }

    /// <summary>The raw stored key record, for transactional
    /// re-link rollback. Null when no key file stands.</summary>
    public byte[]? ReadAiKeyFileRaw() =>
        File.Exists(AiKeyFile)
            ? AtomicFile.ReadAllBytesCapped(AiKeyFile, 64 * 1024)
            : null;

    public void RestoreAiKeyFileRaw(byte[]? raw)
    {
        if (raw is null) { DeleteAiKey(); return; }
        AtomicFile.WriteNoFollow(AiKeyFile, raw);
    }

    private (string? Key, string? Binding, bool Legacy) ReadAiKeyRecord()
    {
        if (!File.Exists(AiKeyFile)) return (null, null, false);
        byte[] plain = Dpapi.Unprotect(
            AtomicFile.ReadAllBytesCapped(AiKeyFile, 64 * 1024));
        try
        {
            string text = StrictUtf8.GetString(plain);
            if (text.StartsWith('{'))
            {
                using var doc = JsonDocument.Parse(text);
                var root = doc.RootElement;
                string? binding = root.TryGetProperty("binding", out var b)
                    && b.ValueKind == JsonValueKind.String
                    ? b.GetString() : null;
                string? key = root.TryGetProperty("key", out var k)
                    && k.ValueKind == JsonValueKind.String
                    ? k.GetString() : null;
                return (key, binding, false);
            }
            // Legacy plain key: no binding was stored with it.
            return (text, null, true);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    /// <summary>The key for the currently consented destination, or
    /// null. A key bound to any other binding — an old key after
    /// re-linking, an orphan after import/unlink — is never
    /// returned and so never sent.</summary>
    public string? GetAiKey()
    {
        if (!File.Exists(AiKeyFile)) { AiKeyCorrupt = false; return null; }
        try
        {
            var (key, binding, legacy) = ReadAiKeyRecord();
            if (key is null || !AiGuard.IsValidApiKey(key))
            {
                AiKeyCorrupt = true;
                return null;
            }
            if (Data.Settings.AiProvider is null
                || string.IsNullOrEmpty(State.AiConsentBinding))
            {
                AiKeyCorrupt = false;
                return null;
            }
            if (legacy)
            {
                // A legacy key is accepted only for the standing
                // consented destination, and migrated to the bound
                // form on first read — never written behind a
                // gate; the read itself still stands.
                if (!Gated && !DataDirSuspicious
                    && !SuppressShutdownSave)
                    try { SetAiKey(key, State.AiConsentBinding); }
                    catch { /* read still stands; migration retries */ }
                AiKeyCorrupt = false;
                return key;
            }
            if (binding != State.AiConsentBinding)
            {
                AiKeyCorrupt = false;
                return null;
            }
            AiKeyCorrupt = false;
            return key;
        }
        catch
        {
            AiKeyCorrupt = true;
            return null;
        }
    }

    /// <summary>Deletes an orphaned key (no provider, or a binding
    /// that no longer matches) and verifies the deletion. A legacy
    /// key for the standing destination migrates instead.</summary>
    public void CleanupOrphanAiKey()
    {
        if (Gated || DataDirSuspicious
            || SuppressShutdownSave) return;
        if (!File.Exists(AiKeyFile)) return;
        try
        {
            var (key, binding, legacy) = ReadAiKeyRecord();
            bool orphan = Data.Settings.AiProvider is null
                || string.IsNullOrEmpty(State.AiConsentBinding)
                || (!legacy && binding != State.AiConsentBinding);
            if (orphan)
            {
                if (!DeleteAiKey())
                    LastSaveError = "ai-key-delete-failed";
            }
            else if (legacy && key is not null
                && AiGuard.IsValidApiKey(key))
            {
                try { SetAiKey(key, State.AiConsentBinding); }
                catch { /* migration retries on read */ }
            }
        }
        catch { AiKeyCorrupt = true; }
    }

    /// <summary>Deletes the key file and verifies it is gone.
    /// False is reported, never swallowed.</summary>
    public bool DeleteAiKey()
    {
        try
        {
            if (File.Exists(AiKeyFile)) File.Delete(AiKeyFile);
        }
        catch { /* verified below */ }
        bool gone = !File.Exists(AiKeyFile);
        AiKeyDeleteFailed = !gone;
        if (gone) AiKeyCorrupt = false;
        else LastSaveError = "ai-key-delete-failed";
        return gone;
    }
    public bool HasAiKey => File.Exists(AiKeyFile);
    /// <summary>A key that matches the standing consent binding.</summary>
    public bool HasUsableAiKey => GetAiKey() is not null;

    private string MigrationMarkerPath =>
        Path.Combine(RoamingDir, "migration-in-progress");

    private string? MigrationDatasetHash(
        IEnumerable<string>? intended = null)
    {
        try
        {
            using var sha = SHA256.Create();
            bool any = false;
            // The intended-file list is part of the bound
            // material: editing the marker list, or swapping
            // a roaming app-state/ai-key, invalidates it.
            string[] intendedCanon = CanonicalMigrationList(
                intended ?? Array.Empty<string>());
            byte[] listBytes = Encoding.UTF8.GetBytes(
                "intended\n"
                + string.Join(",", intendedCanon) + "\n");
            sha.TransformBlock(listBytes, 0,
                listBytes.Length, null, 0);
            foreach (string name in new[]
                     { "data.bin", "data.bin.bak",
                       "data.bin.anchor", "app-state.dpapi",
                       "ai-key.dpapi" })
            {
                string local = Path.Combine(Dir, name);
                string roaming = Path.Combine(RoamingDir, name);
                string? path = File.Exists(local) ? local
                    : File.Exists(roaming) ? roaming : null;
                if (path is null)
                {
                    byte[] absent = Encoding.UTF8.GetBytes(
                        name + "\nabsent\n");
                    sha.TransformBlock(absent, 0,
                        absent.Length, null, 0);
                    continue;
                }
                var info = new FileInfo(path);
                if (info.Length
                    > MigrationResume.MigrationCapFor(name))
                    return null;
                byte[] nameBytes = Encoding.UTF8.GetBytes(
                    name + "\n" + info.Length + "\n");
                sha.TransformBlock(nameBytes, 0,
                    nameBytes.Length, null, 0);
                using var stream = new FileStream(path,
                    FileMode.Open, FileAccess.Read,
                    FileShare.Read);
                byte[] buffer = new byte[81920];
                int read;
                while ((read = stream.Read(
                           buffer, 0, buffer.Length)) > 0)
                    sha.TransformBlock(buffer, 0, read,
                        null, 0);
                any = true;
            }
            if (!any) return null;
            sha.TransformFinalBlock(
                Array.Empty<byte>(), 0, 0);
            return Convert.ToHexString(sha.Hash!)
                .ToLowerInvariant();
        }
        catch { return null; }
    }

    // Files a crashed migration had already proven and
    // intended to move, bound to the dataset hash. A
    // pre-existing stranded state without this marker is
    // indistinguishable from deliberate deletion plus a
    // foreign dataset, so it still never merges.
    private static string[] CanonicalMigrationList(
        IEnumerable<string> names)
    {
        string[] order =
        {
            "data.bin", "data.bin.bak", "data.bin.anchor",
            "app-state.dpapi", "ai-key.dpapi",
        };
        var set = new HashSet<string>(names);
        return order.Where(set.Contains).ToArray();
    }

    private HashSet<string> MigrationInProgressFiles()
    {
        var files = new HashSet<string>();
        try
        {
            if (!File.Exists(MigrationMarkerPath))
                return files;
            // Bounded read: a planted huge marker is never
            // read whole.
            string[] lines = StrictUtf8.GetString(
                    AtomicFile.ReadAllBytesCapped(
                        MigrationMarkerPath, 4096))
                .Split('\n', StringSplitOptions.TrimEntries);
            if (lines.Length < 3 || lines[0] != "v1")
                return files;
            string[] listed = lines[2].Split(',',
                StringSplitOptions.RemoveEmptyEntries
                    | StringSplitOptions.TrimEntries);
            string[] canon = CanonicalMigrationList(listed);
            // Unknown or duplicated names invalidate.
            if (canon.Length != listed.Length
                || canon.Length == 0)
                return files;
            string? hash = MigrationDatasetHash(canon);
            if (hash is null || lines[1] != hash)
                return files;
            foreach (string name in canon)
                files.Add(name);
        }
        catch { files.Clear(); }
        return files;
    }

    /// <summary>One-time move of the old Roaming profile to Local.
    /// Only when Local has no data yet; if both exist Local wins and
    /// the user is told. Files are copied then the originals renamed
    /// with a .moved-to-local suffix, never deleted outright.</summary>
    private void MigrateFromRoaming()
    {
        // Never read, copy, rename, or clean through a
        // reparse Roaming/Local tree.
        try
        {
            if (AtomicFile.HasReparseAncestor(
                    Path.Combine(RoamingDir, "probe"))
                || AtomicFile.HasReparseAncestor(
                    Path.Combine(Dir, "probe")))
                return;
            var roamingInfo = new DirectoryInfo(RoamingDir);
            if (roamingInfo.Exists
                && (roamingInfo.Attributes
                    & FileAttributes.ReparsePoint) != 0)
                return;
        }
        catch { return; }
        // Group facts snapshot: core and device
        // files move only as one dataset; a stranded
        // .bak/app-state/ai-key beside a different Local main
        // never merges into it.
        bool RExists(string n) =>
            File.Exists(Path.Combine(RoamingDir, n));
        bool migLocalMain = File.Exists(MainFile);
        bool migLocalAnchor = File.Exists(MainFile + ".anchor");
        bool migLocalBak = File.Exists(MainFile + ".bak");
        bool migLocalApp = File.Exists(AppStateFile);
        bool migLocalKey = File.Exists(AiKeyFile);
        bool migRoamMain = RExists("data.bin");
        bool migRoamAnchor = RExists("data.bin.anchor");
        bool migRoamBak = RExists("data.bin.bak");
        bool migRoamApp = RExists("app-state.dpapi");
        bool migRoamKey = RExists("ai-key.dpapi");
        bool migMarker = RExists("data.bin.moved-to-local");
        bool migIdenticalMain = migLocalMain && migRoamMain
            && SameFileBytes(MainFile,
                Path.Combine(RoamingDir, "data.bin"));
        bool migIdenticalAnchor = migLocalAnchor
            && migRoamAnchor
            && SameFileBytes(MainFile + ".anchor",
                Path.Combine(RoamingDir, "data.bin.anchor"));
        var migInProgressFiles = MigrationInProgressFiles();
        string[] migNames =
        {
            "data.bin", "data.bin.bak", "data.bin.anchor",
            "app-state.dpapi", "ai-key.dpapi",
        };
        var migIntended = migNames.Where(name =>
            RExists(name)
            && MigrationResume.ShouldMigrateFile(name,
                migLocalMain, migLocalAnchor, migLocalBak,
                migLocalApp, migLocalKey,
                migRoamMain, migRoamAnchor, migRoamBak,
                migRoamApp, migRoamKey,
                migMarker, migIdenticalMain,
                migIdenticalAnchor,
                migInProgressFiles.Contains(name))).ToList();
        // A new intended file appearing while a marker
        // stands rewrites the marker with the union, so a
        // crash never strands it unrecorded.
        if (migIntended.Count > 0
            && MigrationResume.MarkerNeedsRewrite(
                migIntended, migInProgressFiles))
        {
            try
            {
                string[] canonIntended =
                    CanonicalMigrationList(migIntended
                        .Concat(migInProgressFiles)
                        .Distinct().ToList());
                string? hash = MigrationDatasetHash(
                    canonIntended);
                if (hash is not null)
                    AtomicFile.WriteNoFollow(
                        MigrationMarkerPath,
                        Encoding.UTF8.GetBytes("v1\n" + hash
                            + "\n" + string.Join(",",
                                canonIntended) + "\n"));
            }
            catch { /* migration still proceeds; a crash
                       then leaves the old stranded shape */ }
        }
        // Resumable file by file: a crash halfway leaves some files
        // moved and the rest still in Roaming, and the next launch
        // finishes the job instead of stranding them behind the
        // "Local already has data" shortcut.
        foreach (string name in migNames)
        {
            try
            {
                string from = Path.Combine(RoamingDir, name);
                if (!File.Exists(from)) continue;
                var fromInfo = new FileInfo(from);
                if (fromInfo.LinkTarget is not null
                    || (fromInfo.Attributes
                        & FileAttributes.ReparsePoint) != 0
                    || (fromInfo.Attributes
                        & FileAttributes.Directory) != 0)
                    continue;
                long cap = MigrationResume.MigrationCapFor(name);
                if (cap <= 0 || fromInfo.Length > cap)
                {
                    RoamingDataAlsoExists = true;
                    continue;
                }
                // Orphan AI key: no dataset beside it, never
                // resurrected into Local.
                // Snapshot facts only, never live File.Exists:
                // moving data.bin first creates the marker, and
                // a live check would then read this first
                // migration as already-completed and rename
                // the key away without copying it.
                if (name == "ai-key.dpapi"
                    && !migInProgressFiles.Contains(name)
                    && MigrationResume.AiKeyIsOrphan(
                        migRoamMain, migRoamAnchor, migRoamApp,
                        migMarker, migRoamBak))
                    continue;
                // Migration already completed for the data file
                // and the local key is absent: the key was
                // deleted on purpose (unlink/import/fresh start)
                // and the roaming copy must not resurrect it.
                if (name == "ai-key.dpapi"
                    && !migInProgressFiles.Contains(name)
                    && !migLocalKey && migMarker)
                {
                    try { File.Move(from,
                        from + ".moved-to-local"); }
                    catch { /* leftover is harmless */ }
                    continue;
                }
                // Identical copy already landed locally
                // (crash before the source rename): finish
                // the move by renaming the source, with
                // same-dataset proof so a foreign identical
                // file is not renamed away.
                string localCopy = Path.Combine(Dir, name);
                bool distinctMains = migLocalMain
                    && migRoamMain && !migIdenticalMain;
                bool identicalProof =
                    migInProgressFiles.Contains(name)
                    || migIdenticalMain
                    || name == "data.bin"
                    || (name == "data.bin.anchor"
                        && !migRoamMain)
                    || (migMarker && !distinctMains);
                if (identicalProof
                    && File.Exists(localCopy)
                    && SameFileBytes(from, localCopy))
                {
                    try
                    {
                        File.Move(from,
                            from + ".moved-to-local");
                        MigratedFromRoaming = true;
                    }
                    catch { RoamingDataAlsoExists = true; }
                    continue;
                }
                if (!MigrationResume.ShouldMigrateFile(name,
                        migLocalMain, migLocalAnchor, migLocalBak,
                        migLocalApp, migLocalKey,
                        migRoamMain, migRoamAnchor, migRoamBak,
                        migRoamApp, migRoamKey,
                        migMarker, migIdenticalMain,
                        migIdenticalAnchor,
                        migInProgressFiles.Contains(name)))
                {
                    if (!File.Exists(Path.Combine(Dir, name))
                        || !SameFileBytes(from,
                            Path.Combine(Dir, name)))
                        RoamingDataAlsoExists = true;
                    continue;
                }
                string to = Path.Combine(Dir, name);
                if (File.Exists(to))
                {
                    // Identical copy already landed (crash before the
                    // rename): finish the move. Different content in
                    // both places: Local wins and the user is told.
                    if (SameFileBytes(from, to))
                    {
                        try { File.Move(from, from + ".moved-to-local"); }
                        catch { /* leftover is harmless */ }
                        MigratedFromRoaming = true;
                    }
                    else RoamingDataAlsoExists = true;
                    continue;
                }
                Directory.CreateDirectory(Dir);
                string tmp = to + ".migrating-" + Guid.NewGuid().ToString("N");
                try
                {
                    // Capped streaming copy, restrictive temp
                    // ACL before bytes (CopyCapped), then the
                    // migrating name lands atomically.
                    AtomicFile.CopyCapped(from, tmp, cap);
                    File.Move(tmp, to);
                }
                finally
                {
                    try { if (File.Exists(tmp)) File.Delete(tmp); }
                    catch { /* best effort */ }
                }
                try { File.Move(from, from + ".moved-to-local"); }
                catch { /* copy succeeded; leftover is harmless */ }
                MigratedFromRoaming = true;
            }
            catch { /* one file's failure leaves the rest resumable */ }
        }
        try
        {
            var intended = migIntended
                .Concat(migInProgressFiles)
                .Distinct().ToList();
            // The marker deletes only once every intended
            // file stands in Local and its Roaming source
            // rename has landed (source no longer stands):
            // a failed rename keeps the marker so the next
            // launch resumes.
            if (MigrationResume.MarkerCanDelete(
                    intended.Select(name => (
                        File.Exists(Path.Combine(Dir, name)),
                        File.Exists(Path.Combine(
                            RoamingDir, name))))))
                File.Delete(MigrationMarkerPath);
        }
        catch { /* a stale marker is hash-bound and inert
                   once the dataset moves on */ }
    }

    private static bool SameFileBytes(string a, string b)
    {
        try
        {
            var ia = new FileInfo(a);
            var ib = new FileInfo(b);
            if (ia.Length != ib.Length
                || ia.Length > 160L * 1024 * 1024)
                return false;
            // Streaming hashes: never both files in memory.
            static byte[] Hash(string path)
            {
                using var stream = new FileStream(path,
                    FileMode.Open, FileAccess.Read,
                    FileShare.Read);
                return SHA256.HashData(stream);
            }
            return Hash(a).AsSpan().SequenceEqual(Hash(b));
        }
        catch { return false; }
    }

    /// <summary>Best-effort machine marker naming the Windows account
    /// that first ran the app here (SID + name only, no secrets), so a
    /// different account — including an elevated run under another
    /// account — is warned that it is opening a separate profile
    /// instead of silently switching data/DPAPI/hosts token.</summary>
    /// <summary>ProgramData folder itself: owner and ACL
    /// judged like the marker. A foreign-owned or
    /// other-writable (or null-DACL/unreadable) folder is
    /// suspicious and nothing is trusted or written in it.</summary>
    private static bool ProgramDataDirSuspicious(
        string dir, string sid, string? markerSid)
    {
        if (!OperatingSystem.IsWindows()
            || !Directory.Exists(dir)) return false;
        try
        {
            var security = new DirectoryInfo(dir)
                .GetAccessControl();
            var owner = security.GetOwner(
                typeof(System.Security.Principal
                    .SecurityIdentifier))
                as System.Security.Principal
                    .SecurityIdentifier;
            bool OwnerAllowed(string? value) =>
                AclVerdict.SidEquals(value, sid)
                || (markerSid is not null
                    && AclVerdict.SidEquals(value, markerSid))
                || AclVerdict.SidEquals(value, "S-1-5-18")
                || AclVerdict.SidEquals(value, "S-1-5-32-544");
            if (owner is null || !OwnerAllowed(owner.Value))
                return true;
            string sddl = security
                .GetSecurityDescriptorSddlForm(
                    System.Security.AccessControl
                        .AccessControlSections.Access);
            if (sddl.Contains("D:NO_ACCESS_CONTROL")
                || !sddl.Contains("D:"))
                return true;
            var facts = security
                .GetAccessRules(true, true,
                    typeof(System.Security.Principal
                        .SecurityIdentifier))
                .Cast<System.Security.AccessControl
                    .FileSystemAccessRule>()
                .Select(rule => new AclRuleFact(
                    rule.IdentityReference.Value,
                    rule.AccessControlType
                        == System.Security.AccessControl
                            .AccessControlType.Allow,
                    rule.IsInherited,
                    (int)rule.FileSystemRights,
                    (rule.PropagationFlags
                        & System.Security.AccessControl
                            .PropagationFlags.InheritOnly) != 0,
                    (int)rule.InheritanceFlags))
                .ToList();
            return facts.Select(f => f.Principal).Distinct()
                .Where(principal => !OwnerAllowed(principal)
                    && !AclVerdict.IsCreatorPlaceholder(principal)
                    && !AclVerdict.IsOwnerRightsPlaceholder(
                        principal))
                .Any(principal =>
                    // JudgeRights, not the self surface
                    // alone: an inherit-only write grant
                    // exposes everything created inside
                    // this directory and must judge.
                    (AclVerdict.JudgeRights(
                            facts, principal,
                            isDirectory: true,
                            replacementOnly: false)
                        & AclVerdict.WriteRights) != 0);
        }
        catch { return true; }
    }

    private static void SetProgramDataDirAcl(
        string dir, string sid)
    {
        var security = new System.Security.AccessControl
            .DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        foreach (string principal in new[]
                 { sid, "S-1-5-18", "S-1-5-32-544" })
            security.AddAccessRule(
                new System.Security.AccessControl
                    .FileSystemAccessRule(
                    new System.Security.Principal
                        .SecurityIdentifier(principal),
                    System.Security.AccessControl
                        .FileSystemRights.FullControl,
                    System.Security.AccessControl
                        .InheritanceFlags.ContainerInherit
                        | System.Security.AccessControl
                            .InheritanceFlags.ObjectInherit,
                    System.Security.AccessControl
                        .PropagationFlags.None,
                    System.Security.AccessControl
                        .AccessControlType.Allow));
        security.AddAccessRule(
            new System.Security.AccessControl
                .FileSystemAccessRule(
                new System.Security.Principal
                    .SecurityIdentifier("S-1-5-11"),
                System.Security.AccessControl
                    .FileSystemRights.ReadAndExecute,
                System.Security.AccessControl
                    .InheritanceFlags.ContainerInherit
                    | System.Security.AccessControl
                        .InheritanceFlags.ObjectInherit,
                System.Security.AccessControl
                    .PropagationFlags.None,
                System.Security.AccessControl
                    .AccessControlType.Allow));
        new DirectoryInfo(dir).SetAccessControl(security);
    }

    private void CheckMachineOwner(bool readOnly = false)
    {
        try
        {
            string sid, name;
            using (var identity = System.Security.Principal.WindowsIdentity.GetCurrent())
            {
                sid = identity.User?.Value ?? "";
                name = identity.Name ?? "";
            }
            if (sid.Length == 0) return;
            string dir = Path.Combine(
                Environment.GetFolderPath(
                    Environment.SpecialFolder.CommonApplicationData), "DjnProctor");
            string file = Path.Combine(dir, "owner.txt");
            // A reparse point where the marker or its directory
            // should be is planted until proven otherwise: its
            // contents are not trusted and nothing is written
            // through it.
            // LinkTarget, not Exists: a dangling junction
            // or symlink does not "exist" yet still
            // redirects the write.
            if (new DirectoryInfo(dir).LinkTarget is not null
                || new FileInfo(file).LinkTarget is not null
                || (Directory.Exists(dir)
                    && (new DirectoryInfo(dir).Attributes
                        & FileAttributes.ReparsePoint) != 0)
                || (File.Exists(file)
                    && (new FileInfo(file).Attributes
                        & FileAttributes.ReparsePoint) != 0))
            {
                OwnerMarkerSuspicious = true;
                return;
            }
            if (File.Exists(file))
            {
                byte[] raw = AtomicFile.ReadAllBytesCapped(file, 4096);
                // An empty marker (crash between create and
                // write) is repaired by this account, not
                // left suspicious forever.
                if (raw.Length == 0 && !readOnly)
                {
                    // Repair only a marker this account (or
                    // SYSTEM/Administrators) owns in a
                    // non-suspicious directory: an empty
                    // marker left by another account's crash
                    // is not this account's to claim.
                    if (OperatingSystem.IsWindows())
                    {
                        try
                        {
                            var owner = new FileInfo(file)
                                .GetAccessControl()
                                .GetOwner(typeof(
                                    System.Security.Principal
                                        .SecurityIdentifier))
                                as System.Security.Principal
                                    .SecurityIdentifier;
                            if (owner is null
                                || (!AclVerdict.SidEquals(
                                        owner.Value, sid)
                                    && !AclVerdict.SidEquals(
                                        owner.Value,
                                        "S-1-5-18")
                                    && !AclVerdict.SidEquals(
                                        owner.Value,
                                        "S-1-5-32-544"))
                                || ProgramDataDirSuspicious(
                                    dir, sid, sid))
                            {
                                OwnerMarkerSuspicious = true;
                                return;
                            }
                        }
                        catch
                        {
                            OwnerMarkerSuspicious = true;
                            return;
                        }
                    }
                    try
                    {
                        using var stream = new FileStream(file,
                            FileMode.Open, FileAccess.Write,
                            FileShare.None);
                        if (stream.Length == 0)
                        {
                            if (OperatingSystem.IsWindows())
                                try { SetOwnerMarkerAcl(file, sid); }
                                catch { }
                            byte[] bytes = Encoding.UTF8.GetBytes(
                                sid + "\n" + name + "\n");
                            stream.Write(bytes, 0, bytes.Length);
                            stream.Flush(flushToDisk: true);
                        }
                    }
                    catch { /* best effort */ }
                    return;
                }
                string[] lines = StrictUtf8.GetString(raw)
                    .Split('\n', StringSplitOptions.TrimEntries);
                bool sidShape = lines.Length >= 1
                    && lines[0].Length is >= 8 and <= 200
                    && lines[0].StartsWith("S-",
                        StringComparison.OrdinalIgnoreCase)
                    && lines[0].All(c => char.IsAsciiLetterOrDigit(c) || c == '-')
                    // A group/system SID never ran the app
 // First.
                    && !AclVerdict.IsBroadDenyPrincipal(lines[0])
                    && !AclVerdict.SidEquals(lines[0], "S-1-5-18")
                    && !AclVerdict.SidEquals(
                        lines[0], "S-1-5-32-544")
                    && !AclVerdict.SidEquals(lines[0], "S-1-5-19")
                    && !AclVerdict.SidEquals(lines[0], "S-1-5-20")
                    && !lines[0].StartsWith("S-1-5-32-",
                        StringComparison.OrdinalIgnoreCase);
                if (!sidShape)
                {
                    OwnerMarkerSuspicious = true;
                    return;
                }
                if (ProgramDataDirSuspicious(
                        dir, sid, lines[0]))
                {
                    OwnerMarkerSuspicious = true;
                    return;
                }
                // A marker owned by a third account, or writable by
                // everyone, does not prove who ran first.
                if (OperatingSystem.IsWindows())
                {
                    var security = new FileInfo(file).GetAccessControl();
                    var owner = security.GetOwner(
                        typeof(System.Security.Principal.SecurityIdentifier))
                        as System.Security.Principal.SecurityIdentifier;
                    // Every broad principal, generic-rights
                    // spellings included, net of broad Deny
 //.
                    var markerFacts = security
                        .GetAccessRules(true, true,
                            typeof(System.Security.Principal.SecurityIdentifier))
                        .Cast<System.Security.AccessControl.FileSystemAccessRule>()
                        .Select(rule => new AclRuleFact(
                            rule.IdentityReference.Value,
                            rule.AccessControlType
                                == System.Security.AccessControl
                                    .AccessControlType.Allow,
                            rule.IsInherited,
                            (int)rule.FileSystemRights,
                            (rule.PropagationFlags
                                & System.Security.AccessControl
                                    .PropagationFlags
                                    .InheritOnly) != 0,
                            (int)rule.InheritanceFlags))
                        .ToList();
                    // Judged like the main Finding: a null
                    // DACL grants everyone everything and
                    // GetAccessRules alone would look empty;
                    // and any writer beyond this account,
                    // the marker account, SYSTEM and
                    // Administrators -- broad or a single
                    // named account such as Guest -- makes
                    // the marker untrustworthy, net of
                    // broad Deny.
                    string markerSddl = security
                        .GetSecurityDescriptorSddlForm(
                            System.Security.AccessControl
                                .AccessControlSections.Access);
                    bool nullDacl = markerSddl.Contains(
                            "D:NO_ACCESS_CONTROL")
                        || !markerSddl.Contains("D:");
                    bool worldWritable = nullDacl
                        || markerFacts
                        .Select(f => f.Principal).Distinct()
                        .Where(principal =>
                            !AclVerdict.SidEquals(
                                principal, sid)
                            && !AclVerdict.SidEquals(
                                principal, lines[0])
                            && !AclVerdict.SidEquals(
                                principal, "S-1-5-18")
                            && !AclVerdict.SidEquals(
                                principal, "S-1-5-32-544")
                            && !AclVerdict
                                .IsCreatorPlaceholder(principal)
                            && !AclVerdict
                                .IsOwnerRightsPlaceholder(
                                    principal))
                        .Any(principal =>
                            (AclVerdict
                                .EffectiveRightsNetOfBroadDeny(
                                    markerFacts, principal)
                                & AclVerdict.WriteRights) != 0);
                    if (worldWritable || owner is null
                        || (owner is not null
                            && !AclVerdict.SidEquals(
                                owner.Value, sid)
                            && !AclVerdict.SidEquals(
                                owner.Value, lines[0])
                            && !AclVerdict.SidEquals(
                                owner.Value, "S-1-5-18")
                            && !AclVerdict.SidEquals(
                                owner.Value, "S-1-5-32-544")))
                    {
                        OwnerMarkerSuspicious = true;
                        return;
                    }
                }
                if (AclVerdict.SidEquals(lines[0], sid) && !readOnly
                    && OperatingSystem.IsWindows())
                    // Repair a marker this account wrote before
                    // Authenticated Users could read it, so a
                    // standard account sees the warning.
                    try { SetOwnerMarkerAcl(file, sid); }
                    catch { /* best effort */ }
                if (!AclVerdict.SidEquals(lines[0], sid))
                {
                    OtherAccountSeen = true;
                    string? otherName = lines.Length > 1 ? lines[1] : null;
                    OtherAccountName = otherName is { Length: <= 200 }
                        && !Validation.HasBidiOrControl(otherName) ? otherName : null;
                }
                return;
            }
            if (readOnly) return;
            if (Directory.Exists(dir)
                && ProgramDataDirSuspicious(dir, sid, null))
            {
                OwnerMarkerSuspicious = true;
                return;
            }
            bool dirExisted = Directory.Exists(dir);
            Directory.CreateDirectory(dir);
            if (!dirExisted && OperatingSystem.IsWindows())
            {
                try { SetProgramDataDirAcl(dir, sid); }
                catch
                {
                    OwnerMarkerSuspicious = true;
                    return;
                }
            }
            // CreateNew: two accounts racing first run cannot
            // overwrite each other's marker. The ACL lands on
            // the empty file before any content: write stays
            // with this account, SYSTEM and Administrators,
            // while Authenticated Users get read only, so a
            // standard account can actually see the marker
            // and the other-account warning can fire.
            using (var stream = new FileStream(file, FileMode.CreateNew,
                       FileAccess.Write, FileShare.None))
            {
                if (OperatingSystem.IsWindows())
                    try { SetOwnerMarkerAcl(file, sid); }
                    catch { /* marker stands; ACL is best effort */ }
                byte[] bytes = Encoding.UTF8.GetBytes(sid + "\n" + name + "\n");
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(flushToDisk: true);
            }
        }
        catch
        {
            // An unreadable/oversized/non-UTF8 marker that
            // stands on disk is suspicious, never silently
 // Trusted or ignored; absence is not
            // an error.
            try
            {
                string marker = Path.Combine(
                    Environment.GetFolderPath(
                        Environment.SpecialFolder
                            .CommonApplicationData),
                    "DjnProctor", "owner.txt");
                if (File.Exists(marker))
                    OwnerMarkerSuspicious = true;
            }
            catch { /* best effort */ }
        }
    }

    private static void SetOwnerMarkerAcl(string file, string sid)
    {
        var security = new System.Security.AccessControl.FileSecurity();
        security.SetAccessRuleProtection(true, false);
        foreach (string principal in new[]
                 { sid, "S-1-5-18", "S-1-5-32-544" })
            security.AddAccessRule(
                new System.Security.AccessControl.FileSystemAccessRule(
                    new System.Security.Principal.SecurityIdentifier(principal),
                    System.Security.AccessControl.FileSystemRights.FullControl,
                    System.Security.AccessControl.AccessControlType.Allow));
        // S-1-5-11 Authenticated Users: read only, never write.
        security.AddAccessRule(
            new System.Security.AccessControl.FileSystemAccessRule(
                new System.Security.Principal.SecurityIdentifier("S-1-5-11"),
                System.Security.AccessControl.FileSystemRights.Read,
                System.Security.AccessControl.AccessControlType.Allow));
        new FileInfo(file).SetAccessControl(security);
    }

    private AppState LoadAppState(bool quarantine = true)
    {
        if (!File.Exists(AppStateFile)) return new AppState();
        try
        {
            var json = Dpapi.Unprotect(
                AtomicFile.ReadAllBytesCapped(AppStateFile, 1024 * 1024));
            using (var parsed = JsonDocument.Parse(json))
            {
                if (parsed.RootElement.ValueKind != JsonValueKind.Object
                    || AiGuard.HasDuplicateKeys(parsed.RootElement))
                    throw new InvalidDataException("app-state structure");
            }
            return JsonSerializer.Deserialize<AppState>(json)
                ?? throw new InvalidDataException("empty app-state");
        }
        catch
        {
            // Corrupt app-state is reported, never silently zeroed.
            // It is quarantined by moving it aside — once, so the next
            // launch does not re-quarantine the same file — and the
            // quarantine is capped so repeated corruption cannot fill
            // the profile.
            AppStateCorrupt = true;
            if (!quarantine) return new AppState();
            try
            {
                string stamp = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture);
                string target = AppStateFile + ".corrupt-" + stamp;
                int suffix = 1;
                while (File.Exists(target)) target = AppStateFile + ".corrupt-" + stamp + "-" + suffix++;
                File.Move(AppStateFile, target);
                // Capped stamp/suffix with the actual
                // newest by write time protected, as in
                // Core: a future stamp or clock rollback
                // never prunes the real newest copy.
                var quarantined = Directory.GetFiles(Dir,
                        "app-state.dpapi.corrupt-*")
                    .ToList();
                // Unified cap: 20 quarantine files kept.
                foreach (string old in QuarantineOrder
                             .PruneCandidates(quarantined, 20,
                                 DateTime.UtcNow,
                                 f =>
                                 {
                                     try
                                     {
                                         return File
                                             .GetLastWriteTimeUtc(f);
                                     }
                                     catch
                                     {
                                         return DateTime.MinValue;
                                     }
                                 }))
                    try { File.Delete(old); } catch { /* best effort */ }
            }
            catch { /* best effort; the warning still shows */ }
            return new AppState();
        }
    }

    /// <summary>App-state is never written while gated. The write
    /// runs inside the save lock, and a queued background snapshot
    /// has its app-state refreshed to this newest state, so an
    /// older snapshot can never land over it; the document job
    /// itself stays valid under its generation.</summary>
    private bool SaveAppState()
    {
        if (Gated || SuppressShutdownSave) return false;
        try
        {
        lock (_saveLock)
        {
            // This write takes a generation, recorded as
            // landed only after it succeeds: if it throws, an
            // older snapshot is not covered and must write
            // its own app-state instead of false-reporting
            // complete.
            int gen = _saveGate.Next();
            SaveAppStateInternal();
            _appStateGeneration = gen;
            _saveGate.RecordAppStateLanded(gen);
            if (_pendingSave is { } pending)
                _pendingSave = pending with { State = State.Clone() };
        }
        return true;
        }
        catch (Exception ex)
        {
            // Reported, never thrown into a session start or
            // a close path.
            LastSaveError = "app-state:" + ex.GetType().Name;
            return false;
        }
    }

    private void SaveAppStateInternal()
    {
        SyncRuntime();
        if (!State.TrimSerializedTo(900_000, Data.Sessions,
                Data.ExitRequests))
            throw new InvalidDataException(
                "app-state does not fit its load cap");
        byte[] plain = JsonSerializer.SerializeToUtf8Bytes(State);
        try
        {
            byte[] cipher = Dpapi.Protect(plain,
                "DjnProctor app-state");
            if (cipher.Length > 1024 * 1024)
                throw new InvalidDataException(
                    "app-state past load cap");
            AtomicFile.WriteNoFollow(AppStateFile, cipher);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }
}
