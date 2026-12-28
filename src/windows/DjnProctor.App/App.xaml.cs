using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Windows;
using DjnProctor.Core;
using Application = System.Windows.Application;

namespace DjnProctor.App;

public partial class App : Application
{
    private static Mutex? _mutex;
    /// <summary>A prepared journal whose swap never landed:
    /// surfaced to the user once, never silently cleaned.</summary>
    internal static bool AbandonedPreparedUpdate { get; private set; }
    private static bool LiveUpdateLock;
    private static bool _mutexOwned;
    private static string? _mutexError;

    /// <summary>Releases the single-instance mutex so a verified
    /// update that just replaced this executable can start while this
    /// process shuts down. Update flow only. Only an owned mutex is
    /// released, and the handle is disposed exactly once.</summary>
    internal static void ReleaseSingleInstanceForUpdate()
    {
        if (_mutexOwned)
        {
            try { _mutex?.ReleaseMutex(); } catch { /* already released */ }
            _mutexOwned = false;
        }
        _mutex?.Dispose();
        _mutex = null;
    }

    /// <summary>Update launch failed after the mutex was released:
    /// take it back so this copy stays the single instance.</summary>
    internal static bool TryReacquireSingleInstance() =>
        // An unowned handle proves nothing: only ownership, or
        // a fresh successful acquire, counts.
        _mutexOwned || AcquireSingleInstance();

    // Single instance across sessions and integrity levels: a Global\
    // mutex whose ACL grants the current user full control, so an
    // elevated copy and a normal copy of the same user still see each
    // other. Known limit, stated honestly: any process can pre-create
    // this name (name squatting) and make the app believe another copy
    // is running; the mutex proves exclusivity, not identity. That is
    // why an access-denied open is reported, never crashed on and never
    // silently ignored.
    private static bool AcquireSingleInstance()
    {
        if (_mutexOwned) { _mutexError = null; return true; }
        _mutexError = null;
        // A previous failed attempt's handle is disposed before a
        // retry, so retries never leak handles that keep the name
        // alive or stack up ownership confusion.
        _mutex?.Dispose();
        _mutex = null;
        // Per-account name: a second Windows account runs its own
        // copy with its own data; the same account elevated and
        // normal still share one instance.
        string sid;
        using (var identity = WindowsIdentity.GetCurrent())
            sid = identity.User?.Value ?? "unknown";
        string sidHash = Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(
                System.Text.Encoding.UTF8.GetBytes(sid)))
            .ToLowerInvariant()[..32];
        string name = @"Global\DjnProctor.SingleInstance." + sidHash;
        try
        {
            var security = new MutexSecurity();
            // Complete descriptor in one SDDL, exactly as the
            // hosts mutex: owner and group are this account,
            // the DACL grants this account full control, and
            // a medium integrity label lets a medium-integrity
            // copy open a mutex an elevated copy created (the
            // DACL alone is not enough under MIC). Appending
            // the label to an access-only SDDL is not a
            // complete descriptor and was silently dropped.
            security.SetSecurityDescriptorSddlForm(
                "O:" + sid + "G:" + sid
                + "D:P(A;;GA;;;" + sid + ")S:(ML;;NW;;;ME)",
                AccessControlSections.All);
            _mutex = CreateMutexWithSecurity(name, security);
        }
        catch (UnauthorizedAccessException)
        {
            // Another copy (possibly elevated, possibly a squatted name)
            // holds it and we may not open it.
            return false;
        }
        catch (Exception ex)
        {
            // A CreateMutexW failure that is not access-denied
            // (invalid name, resource exhaustion) must not
            // crash silently or masquerade as another copy.
            _mutexError = ex.GetType().Name;
            return false;
        }
        try
        {
            _mutexOwned = _mutex.WaitOne(0);
            if (_mutexOwned) _mutexError = null;
            return _mutexOwned;
        }
        catch (AbandonedMutexException)
        {
            // The previous instance died holding it; we own it now.
            _mutexOwned = true;
            _mutexError = null;
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            _mutexOwned = false;
            return false;
        }
        catch (Exception ex)
        {
            _mutexOwned = false;
            _mutexError = ex.GetType().Name;
            return false;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr Descriptor;
        public bool InheritHandle;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateMutexW(
        ref SecurityAttributes attributes, bool initialOwner, string name);

    private static Mutex CreateMutexWithSecurity(string name, MutexSecurity security)
    {
        byte[] descriptor = security.GetSecurityDescriptorBinaryForm();
        IntPtr descriptorPtr = Marshal.AllocHGlobal(descriptor.Length);
        try
        {
            Marshal.Copy(descriptor, 0, descriptorPtr, descriptor.Length);
            var attributes = new SecurityAttributes
            {
                Length = Marshal.SizeOf<SecurityAttributes>(),
                Descriptor = descriptorPtr,
                InheritHandle = false,
            };
            IntPtr handle = CreateMutexW(ref attributes, false, name);
            if (handle == IntPtr.Zero)
            {
                int error = Marshal.GetLastWin32Error();
                if (error == 5) throw new UnauthorizedAccessException();
                throw new InvalidOperationException(
                    $"CreateMutex failed with error {error}.");
            }
            return new Mutex
            {
                SafeWaitHandle = new Microsoft.Win32.SafeHandles.SafeWaitHandle(
                    handle, ownsHandle: true),
            };
        }
        finally { Marshal.FreeHGlobal(descriptorPtr); }
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        // System language first, invariant culture after:
        // "follow system language" must read the real UI
        // language, while numbers/dates stay invariant-shaped.
        L.CaptureSystemLanguage();
        var invariant = System.Globalization.CultureInfo.InvariantCulture;
        System.Globalization.CultureInfo.DefaultThreadCurrentCulture = invariant;
        System.Globalization.CultureInfo.DefaultThreadCurrentUICulture = invariant;
        System.Threading.Thread.CurrentThread.CurrentCulture = invariant;
        System.Threading.Thread.CurrentThread.CurrentUICulture = invariant;
        // Update handoff: the old copy replaced this executable, passed
        // its own path for cleanup, released the mutex and is exiting.
        // Wait briefly for it instead of dying on the mutex.
        string? afterUpdateOldExe = null;
        string? afterUpdateDir = null;
        for (int i = 0; i + 1 < e.Args.Length; i++)
        {
            if (e.Args[i] == "--after-update")
            {
                afterUpdateOldExe = e.Args[i + 1];
                if (i + 2 < e.Args.Length) afterUpdateDir = e.Args[i + 2];
            }
        }
        string? updateReadyPath = null;
        for (int i = 0; i + 1 < e.Args.Length; i++)
            if (e.Args[i] == "--update-ready")
                updateReadyPath = e.Args[i + 1];
        bool acquired = AcquireSingleInstance();
        if (!acquired && afterUpdateOldExe is not null)
        {
            // The updating parent (possibly an elevated
            // explorer handoff) may take a while to release:
            // the mutex must not make the update impossible.
            for (int i = 0; i < 300 && !acquired; i++)
            {
                System.Threading.Thread.Sleep(200);
                acquired = AcquireSingleInstance();
            }
        }
        // A crash between the two update moves is recovered
        // from the journal only once this copy owns the
        // instance, so recovery never moves files under a
        // running copy.
        if (acquired && RecoverInterruptedUpdate())
        {
            Shutdown();
            return;
        }
        if (!acquired)
        {
            if (_mutexError is not null)
            {
                MessageBox.Show(
                    "Djn Proctor could not start: creating its "
                    + "single-instance lock failed (" + _mutexError
                    + "). This does not prove another copy is "
                    + "running. Restart Windows or check for "
                    + "resource exhaustion, then try again. "
                    + "/ تعذّر بدء المراقب: فشل إنشاء قفل النسخة "
                    + "الوحيدة. هذا لا يثبت أن نسخة أخرى تعمل. "
                    + "أعد تشغيل ويندوز أو تحقق من استنفاد "
                    + "الموارد ثم حاول مجددًا.",
                    "Djn Proctor", MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                Shutdown();
                return;
            }
            // Honest mutex scope: the name is per-account, so
            // another Windows account does not block this one.
            MessageBox.Show(
                "Djn Proctor could not start: another copy is "
                + "running under this same Windows account "
                + "(possibly elevated), or its single-instance "
                + "name is held by another process, or access "
                + "to it was denied. Each Windows account has "
                + "its own separate copy and data. Close the "
                + "other copy under this account, then try again. "
                + "/ تعذّر بدء المراقب: نسخة أخرى تعمل تحت حساب "
                + "ويندوز نفسه (ربما بصلاحية إدارة)، أو اسم "
                + "النسخة الوحيدة محجوز من عملية أخرى، أو رُفض "
                + "الوصول إليه. لكل حساب ويندوز نسخته وبياناته "
                + "المنفصلة. أغلق النسخة الأخرى تحت هذا الحساب "
                + "ثم حاول مجددًا.",
                "Djn Proctor", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }
        base.OnStartup(e);
        Store store;
        try
        {
            store = new Store();
            store.Load();
        }
        catch (Exception ex)
        {
            // A load failure is reported and the process
            // exits cleanly, releasing the single-instance
            // mutex: an unhandled crash here would strand
            // the user in a silent crash loop with no
            // reason and no way to report it. Nothing was
            // written by the failed load.
            MessageBox.Show(
                "Djn Proctor could not load its data ("
                + ex.GetType().Name
                + "). Nothing was changed. Restart the app; "
                + "if it repeats, keep the data folder as it "
                + "is and report the error. / تعذّر تحميل "
                + "بيانات المراقب (" + ex.GetType().Name
                + "). لم يتغيّر شيء. أعد تشغيل التطبيق، "
                + "وإن تكرر الخطأ أبقِ مجلد البيانات كما هو "
                + "وأبلغ عن الخطأ.",
                "Djn Proctor", MessageBoxButton.OK,
                MessageBoxImage.Warning);
            ReleaseSingleInstanceForUpdate();
            Shutdown();
            return;
        }
        L.Set(store.Data.Settings);
        // Crash recovery: a leftover hosts section from a dead session is
        // removed (orphan sections of other installs swept when their
        // content matches our shape). While gated — read-only or the
        // anchor gate — nothing is touched until the user decides; the
        // main window runs this after acknowledgement instead.
        bool sessionWasLive = store.Data.Sessions.Any(
            s => s.State is SessionState.Active or SessionState.Paused or SessionState.Break);
        bool hostsRecovered = false;
        bool hostsRecoveryFailed = false;
        bool updateReadyMode = updateReadyPath is not null;
        if (updateReadyMode)
            store.SuppressShutdownSave = true;
        if (!updateReadyMode && !store.Gated && !sessionWasLive
            && Native.AnyHostsSectionState()
                == Native.HostsSectionPresence.Present)
        {
            var result = Native.RemoveHostsBlock(
                store.State.HostsToken, store.State.HostsAppliedDomains);
            // A foreign-token section is never swept and never
            // claimed removed: it warns explicitly and the
            // applied-domains record stays until it is gone.
            // Unknown keeps the applied-domains record.
            bool foreign = Native.ForeignHostsSectionState(
                    store.State.HostsToken)
                != Native.HostsSectionPresence.Absent;
            hostsRecovered = result == Native.HostsResult.Ok
                && !foreign
                && Native.HostsPresentState(store.State.HostsToken)
                    == Native.HostsSectionPresence.Absent;
            hostsRecoveryFailed = !hostsRecovered;
            if (hostsRecovered) store.State.HostsAppliedDomains.Clear();
        }
        // No hosts read at all while gated or proving an
        // update: the legacy check waits for a clean load.
        bool legacyHosts = !updateReadyMode && !store.Gated
            && Native.LegacyHostsBlockPresent();
        var win = new MainWindow(store, hostsRecovered,
            hostsRecoveryFailed, legacyHosts,
            updateReadyMode: updateReadyMode);
        win.Show();
        // Ready signal for the updating parent: mutex held, data
        // loaded, window shown. Only the exact ready-file shape
        // beside this executable is ever written.
        bool readyWritten = !updateReadyMode;
        // Safe decision: a gated load never writes ready
        // and never deletes rollback. The parent keeps the
        // rollback; this copy resumes only through the gate.
        if (store.Gated) readyWritten = false;
        if (!store.Gated && updateReadyPath is not null
            && Environment.ProcessPath is { } exePath)
        {
            try
            {
                string dir = System.IO.Path.GetDirectoryName(exePath)!;
                string readyName = System.IO.Path.GetFileName(updateReadyPath);
                string prefix = "." + System.IO.Path.GetFileName(exePath)
                    + ".ready-";
                if (string.Equals(
                        System.IO.Path.GetDirectoryName(
                            System.IO.Path.GetFullPath(updateReadyPath)),
                        dir, StringComparison.OrdinalIgnoreCase)
                    && readyName.StartsWith(prefix,
                        StringComparison.OrdinalIgnoreCase)
                    && readyName.Length == prefix.Length + 32
                    && readyName[prefix.Length..].All(char.IsAsciiHexDigit))
                {
                    // CreateNew: an existing ready file is never
                    // overwritten into a false proof.
                    using var ready = new System.IO.FileStream(
                        updateReadyPath, System.IO.FileMode.CreateNew,
                        System.IO.FileAccess.Write,
                        System.IO.FileShare.None);
                    // Documented content: this copy proves it is
                    // the verified file by its own SHA-256 and
                    // the one-time suffix in the ready name.
                    string suffix = readyName[prefix.Length..];
                    byte[] payload = System.Text.Encoding.UTF8
                        .GetBytes(UpdateGate.ReadyContent(
                            UpdateGate.HashFile(exePath), suffix));
                    ready.Write(payload, 0, payload.Length);
                    ready.Flush(flushToDisk: true);
                    readyWritten = true;
                }
            }
            catch { /* the parent falls back to the mutex check */ }
        }
        // The new copy has booted, loaded its data, and shown its
        // window: only now may the rollback executable and update
        // leftovers be deleted. Deleting them at process start
        // would destroy the rollback before the new copy proves
        // it can run.
        // Rollback artifacts delete only on ready proof.
        if (readyWritten)
            CleanupUpdateArtifacts(afterUpdateOldExe, afterUpdateDir);
        if (updateReadyMode)
        {
            // Ready proof or not, this copy never stays
            // frozen: Suppress and the update gate lift and
            // blocking/schedules resume. A failed proof only
            // keeps the rollback files and warns the user.
            win.UpdateInProgress = false;
            store.SuppressShutdownSave = false;
            win.ResumeAfterUpdateReady();
            if (!readyWritten)
                MessageBox.Show(
                    "The update ready proof could not be written, "
                    + "so the rollback files were kept. The app "
                    + "resumed normal work (blocking and "
                    + "schedules) instead of staying frozen. "
                    + "/ تعذّرت كتابة إثبات جاهزية التحديث، "
                    + "فبقيت ملفات الرجوع. استأنف التطبيق عمله "
                    + "الطبيعي (الحظر والجداول) بدل أن يبقى "
                    + "مجمّدًا.",
                    "Djn Proctor", MessageBoxButton.OK,
                    MessageBoxImage.Warning);
        }
        if (AbandonedPreparedUpdate)
            MessageBox.Show(
                "An update was prepared but did not complete, "
                + "so the current version kept running. Check "
                + "for updates again when ready. "
                + "/ جُهّز تحديث ولم يكتمل، فبقي الإصدار "
                + "الحالي يعمل. أعد فحص التحديثات عندما "
                + "تكون جاهزًا.",
                "Djn Proctor", MessageBoxButton.OK,
                MessageBoxImage.Warning);
    }

    /// <summary>Recovers an update swap interrupted between its
    /// two moves. The journal beside the target names the old and
    /// staged files and the staged hash; the decision is Core's.
    /// Returns true when this process restored the target and
    /// relaunched it, so startup stops here.</summary>
    private static bool RecoverInterruptedUpdate()
    {
        try
        {
            string? currentExe = Environment.ProcessPath;
            if (currentExe is null) return false;
            string dir = System.IO.Path.GetDirectoryName(currentExe)!;
            string currentName = System.IO.Path.GetFileName(currentExe);
            // Launched directly as the old or staged file while the
            // target is missing: the target name is the base name.
            // Only the exact update shapes strip: a real
            // exe named app.old-1.exe is its own target.
            string targetName =
                UpdateGate.TargetNameFromLaunchedName(
                    currentName);
            string journalPath = System.IO.Path.Combine(dir,
                "." + targetName + ".update-journal.json");
            if (!System.IO.File.Exists(journalPath)) return false;
            if ((System.IO.File.GetAttributes(journalPath)
                    & System.IO.FileAttributes.ReparsePoint) != 0)
                return false;
            // Capped, duplicate-key-refusing journal parse.
            var journal = UpdateGate.ParseUpdateJournal(
                AtomicFile.ReadAllBytesCapped(journalPath,
                    UpdateGate.MaxJournalBytes));
            if (journal is null) return false;
            // Journal names must be the exact 32-hex update
            // shapes beside the target, nothing else.
            string targetForShape = System.IO.Path.Combine(
                dir, targetName);
            if (journal.TargetName != targetName
                || !UpdateGate.IsOldExeBeside(targetForShape,
                    System.IO.Path.Combine(dir, journal.OldName))
                || !UpdateGate.IsStagedNewExeBeside(targetForShape,
                    System.IO.Path.Combine(dir, journal.TempName))
                || journal.Sha256.Length != 64
                || !journal.Sha256.All(char.IsAsciiHexDigit)
                || journal.Phase is not ("prepared" or "swapped"))
                return false;
            string target = System.IO.Path.Combine(dir, targetName);
            string oldPath = System.IO.Path.Combine(dir, journal.OldName);
            string tempPath = System.IO.Path.Combine(dir, journal.TempName);
 // No recovery through a link:
            // target/old/temp reparse state is judged
            // before any hash, move, or launch.
            static bool IsReparsePath(string path)
            {
                try
                {
                    return System.IO.File.Exists(path)
                        && (System.IO.File.GetAttributes(path)
                            & System.IO.FileAttributes
                                .ReparsePoint) != 0;
                }
                catch { return true; }
            }
            if (IsReparsePath(target) || IsReparsePath(oldPath)
                || IsReparsePath(tempPath)
                || AtomicFile.HasReparseAncestor(target))
                return false;
            bool tempHashMatches = System.IO.File.Exists(tempPath)
                && string.Equals(UpdateGate.HashFile(tempPath),
                    journal.Sha256, StringComparison.OrdinalIgnoreCase);
            // An empty oldHash proves nothing: never a blind
            // RestoreOld, and KeepNew/KeepCurrent verify the
            // target fingerprint for the journal phase.
            bool oldHashMatches = journal.OldSha256.Length == 64
                && System.IO.File.Exists(oldPath)
                && string.Equals(UpdateGate.HashFile(oldPath),
                    journal.OldSha256,
                    StringComparison.OrdinalIgnoreCase);
            // Judged by what the target actually is, either
            // phase: a crash between the replace and writing
            // "swapped" is KeepNew, never a stuck journal.
            string? targetHash = System.IO.File.Exists(target)
                ? UpdateGate.HashFile(target) : null;
            bool targetMatchesNew = targetHash is not null
                && string.Equals(targetHash, journal.Sha256,
                    StringComparison.OrdinalIgnoreCase);
            bool targetMatchesOld = targetHash is not null
                && journal.OldSha256.Length == 64
                && string.Equals(targetHash, journal.OldSha256,
                    StringComparison.OrdinalIgnoreCase);
            var decision = UpdateGate.DecideUpdateRecovery(journal,
                System.IO.File.Exists(target),
                System.IO.File.Exists(tempPath), tempHashMatches,
                System.IO.File.Exists(oldPath), oldHashMatches,
                targetMatchesNew, targetMatchesOld);
            if (UpdateGate.IsAbandonedPrepared(journal,
                    System.IO.File.Exists(target),
                    targetMatchesOld, targetMatchesNew))
                AbandonedPreparedUpdate = true;
            switch (decision)
            {
                case UpdateGate.UpdateRecovery.KeepNew:
                case UpdateGate.UpdateRecovery.KeepCurrent:
                    // The target stands; leftovers clean up after
                    // this copy proves it runs.
                    return false;
                case UpdateGate.UpdateRecovery.RestoreTemp:
                case UpdateGate.UpdateRecovery.RestoreOld:
                {
 // Hash-then-move TOCTOU:
                    // re-verify reparse + hash immediately
                    // before the move, verify the landed
                    // target after it, and never launch a
                    // file that does not verify.
                    bool fromTemp = decision
                        == UpdateGate.UpdateRecovery.RestoreTemp;
                    string source = fromTemp ? tempPath : oldPath;
                    string? expected = fromTemp
                        ? journal.Sha256
                        : journal.OldSha256.Length == 64
                            ? journal.OldSha256 : null;
                    if (IsReparsePath(source)
                        || System.IO.File.Exists(target)
                        || (expected is not null
                            && !string.Equals(
                                UpdateGate.HashFile(source),
                                expected,
                                StringComparison
                                    .OrdinalIgnoreCase)))
                        return false;
                    System.IO.File.Move(source, target);
                    if (IsReparsePath(target)
                        || (expected is not null
                            && !string.Equals(
                                UpdateGate.HashFile(target),
                                expected,
                                StringComparison
                                    .OrdinalIgnoreCase)))
                    {
                        try
                        {
                            if (!System.IO.File.Exists(source))
                                System.IO.File.Move(target,
                                    source);
                        }
                        catch { /* journal stands */ }
                        return false;
                    }
                    break;
                }
                default:
                    return false;
            }
            try
            {
                string journalHash =
                    UpdateGate.HashFile(journalPath);
                for (int attempt = 0; attempt < 5
                         && System.IO.File.Exists(journalPath);
                     attempt++)
                    if (AtomicFile.DeleteFileVerified(
                            journalPath, journalHash))
                        break;
            }
            catch { }
            // Hand the instance over: release first, and the
            // restored copy retries the mutex as an
            // after-update launch. If the launch itself fails,
            // take the mutex back and keep running this copy
            // instead of continuing unowned.
            ReleaseSingleInstanceForUpdate();
            try
            {
                var launched = Native.LaunchUnelevated(target,
                    $"--after-update \"{oldPath}\"");
                if (launched is null)
                    throw new InvalidOperationException(
                        "recovery launch returned nothing");
            }
            catch
            {
                TryReacquireSingleInstance();
                return false;
            }
            return true;
        }
        catch { return false; }
    }

    /// <summary>Removes the replaced old executable, the update
    /// download folder, and any stale update leftovers. Best effort
    /// with retries: the old process may still be exiting and holding
    /// its image. Only our own naming patterns are touched.</summary>
    private static void CleanupUpdateArtifacts(string? oldExe, string? updateDir)
    {
        string? currentExe = Environment.ProcessPath;
        string updatesRoot = System.IO.Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.LocalApplicationData),
            "DjnProctor", "updates");
        // Only the exact handoff shapes are ever deleted: the old
        // exe is <this exe>.old-<32 hex> beside this exe, and the
        // update folder is the one passed folder inside updates/.
        // A normal start sweeps only documented .old- leftovers
        // beside the exe — never the whole updates tree — and a
        // reparse point (junction/symlink) is never followed.
        bool IsReparse(string path)
        {
            try
            {
                return (System.IO.File.GetAttributes(path)
                    & System.IO.FileAttributes.ReparsePoint) != 0;
            }
            catch { return true; }
        }
        // The sweep never races another install or account:
        // beside-exe artifacts are deleted only when a week
        // old and not named by a standing journal (an update
        // in flight, possibly another account's, keeps its
        // files), and own-profile update folders only when a
        // day old. The explicit handoff paths above are the
        // only immediate deletions.
        bool IsStale(string path, double days)
        {
            // A live update (fresh lock heartbeat) keeps
            // every one of its files: cleanup deletes
            // nothing of an update still in flight.
            if (LiveUpdateLock) return false;
            try
            {
                return System.IO.File.GetLastWriteTimeUtc(path)
                    < DateTime.UtcNow.AddDays(-days);
            }
            catch { return false; }
        }
        // An update folder is stale only when every file in
        // it is stale, not by directory mtime alone.
        bool DirStale(string dir, double days)
        {
            if (LiveUpdateLock) return false;
            try
            {
                if (!IsStale(dir, days)) return false;
                // Walked by hand, never through a reparse
                // point: EnumerateFiles(AllDirectories)
                // traverses a junction inside the folder
                // and would judge staleness by files that
                // are not in the tree at all.
                var pending = new System.Collections.Generic
                    .Stack<string>();
                pending.Push(dir);
                int seen = 0;
                while (pending.Count > 0)
                {
                    string current = pending.Pop();
                    foreach (string entry in System.IO.Directory
                                 .GetFileSystemEntries(current))
                    {
                        if (++seen > 100000) return false;
                        var info = new System.IO.FileInfo(entry);
                        bool reparse = (info.Attributes
                            & System.IO.FileAttributes
                                .ReparsePoint) != 0;
                        bool isDir = (info.Attributes
                            & System.IO.FileAttributes
                                .Directory) != 0;
                        if (isDir && !reparse)
                            pending.Push(entry);
                        else if (!IsStale(entry, days))
                            return false;
                    }
                }
                return true;
            }
            catch { return false; }
        }
        var journalNames = new System.Collections.Generic.HashSet<string>(
            StringComparer.OrdinalIgnoreCase);
        // Immediate --after-update deletion needs a standing
        // journal naming the old exe, the old exe matching
        // its recorded fingerprint, and this exe matching the
        // journal's new fingerprint. Shape alone never deletes.
        bool handoffVerified = false;
        string? verifiedJournalPath = null;
        string? journalContentHash = null;
        string? handoffOldExpected = null;
        string? handoffNewExpected = null;
        // A standing journal whose target this running copy
        // proves (hash = new or old, either phase) cleans up
        // now that this copy has booted and shown its window,
        // with no --after-update handoff needed. A fresh
        // update lock means another account may be mid-swap:
        // its journal and files are left alone.
        string? journalCleanupPath = null;
        string? journalOldPath = null;
        string? journalTempPath = null;
        string? journalOldExpected = null;
        string? journalTempExpected = null;
        string? journalCurrentHash = null;
        // Live lock stands on its own, journal or not: a
        // lock written before its journal still protects
        // every artifact of the update in flight.
        try
        {
            if (currentExe is not null)
            {
                string lockOnly = System.IO.Path.Combine(
                    System.IO.Path.GetDirectoryName(currentExe)!,
                    "." + System.IO.Path.GetFileName(currentExe)
                        + ".update-lock");
                if (System.IO.File.Exists(lockOnly)
                    && !IsReparse(lockOnly)
                    && UpdateGate.IsUpdateLockLive(
                        System.IO.File.GetLastWriteTimeUtc(lockOnly),
                        DateTime.UtcNow))
                    LiveUpdateLock = true;
            }
        }
        catch { /* unknown lock: age rule still guards */ }
        try
        {
            if (currentExe is not null)
            {
                string journalPath = System.IO.Path.Combine(
                    System.IO.Path.GetDirectoryName(currentExe)!,
                    "." + System.IO.Path.GetFileName(currentExe)
                        + ".update-journal.json");
                if (System.IO.File.Exists(journalPath)
                    && !IsReparse(journalPath))
                {
                    byte[] journalBytes =
                        AtomicFile.ReadAllBytesCapped(journalPath,
                            UpdateGate.MaxJournalBytes);
                    journalContentHash = Convert.ToHexString(
                        System.Security.Cryptography.SHA256
                            .HashData(journalBytes))
                        .ToLowerInvariant();
                    var journal = UpdateGate.ParseUpdateJournal(
                        journalBytes);
                    if (journal is not null)
                    {
                        journalNames.Add(journal.OldName);
                        journalNames.Add(journal.TempName);
                        string exeDir0 = System.IO.Path
                            .GetDirectoryName(currentExe)!;
                        string lockPath0 = System.IO.Path.Combine(
                            exeDir0,
                            "." + System.IO.Path.GetFileName(currentExe)
                                + ".update-lock");
                        bool lockFresh =
                            System.IO.File.Exists(lockPath0)
                            && UpdateGate.IsUpdateLockLive(
                                System.IO.File.GetLastWriteTimeUtc(
                                    lockPath0),
                                DateTime.UtcNow);
                        if (lockFresh) LiveUpdateLock = true;
                        string currentHash =
                            UpdateGate.HashFile(currentExe);
                        bool provesTarget =
                            string.Equals(currentHash,
                                journal.Sha256,
                                StringComparison.OrdinalIgnoreCase)
                            || (journal.OldSha256.Length == 64
                                && string.Equals(currentHash,
                                    journal.OldSha256,
                                    StringComparison.OrdinalIgnoreCase))
                            // Legacy journal: no
                            // old fingerprint exists; this
                            // running non-new target is the
                            // current file, so after the
                            // abandoned notice the exact-shape
                            // leftovers clean instead of
                            // sticking forever.
                            || (journal.OldSha256.Length == 0
                                && journal.Phase == "prepared");
                        string oldCandidate = System.IO.Path.Combine(
                            exeDir0, journal.OldName);
                        string tempCandidate = System.IO.Path.Combine(
                            exeDir0, journal.TempName);
                        // Legacy cleanup needs per-file hash
 // Proof: temp matches the
                        // journal new hash or this copy, old
                        // duplicates this copy (or the modern
                        // old hash). Shape alone deletes
                        // nothing, legacy included.
                        bool FileProven(string path,
                            string? expected)
                        {
                            if (!System.IO.File.Exists(path))
                                return true;
                            if (IsReparse(path)) return false;
                            string h = UpdateGate.HashFile(path);
                            return string.Equals(h, currentHash,
                                    StringComparison
                                        .OrdinalIgnoreCase)
                                || (expected is { Length: 64 }
                                    && string.Equals(h, expected,
                                        StringComparison
                                            .OrdinalIgnoreCase));
                        }
                        bool leftoversProven =
                            FileProven(oldCandidate,
                                journal.OldSha256)
                            && FileProven(tempCandidate,
                                journal.Sha256);
                        // Abandoned prepared included: the
                        // notice is shown this launch, and
                        // hash-proven leftovers with no live
                        // lock clean instead of sticking (and
                        // re-noticing) forever.
                        if (!lockFresh && leftoversProven
                            && provesTarget
                            && UpdateGate.IsOldExeBeside(
                                currentExe, oldCandidate)
                            && UpdateGate.IsStagedNewExeBeside(
                                currentExe, tempCandidate))
                        {
                            journalCleanupPath = journalPath;
                            journalOldPath = oldCandidate;
                            journalTempPath = tempCandidate;
                            journalOldExpected =
                                journal.OldSha256;
                            journalTempExpected = journal.Sha256;
                            journalCurrentHash = currentHash;
                        }
                        if (oldExe is not null
                            && string.Equals(
                                System.IO.Path.GetFileName(oldExe),
                                journal.OldName,
                                StringComparison.OrdinalIgnoreCase)
                            && journal.OldSha256.Length == 64
                            && System.IO.File.Exists(oldExe)
                            && string.Equals(
                                UpdateGate.HashFile(oldExe),
                                journal.OldSha256,
                                StringComparison.OrdinalIgnoreCase)
                            && string.Equals(
                                UpdateGate.HashFile(currentExe),
                                journal.Sha256,
                                StringComparison.OrdinalIgnoreCase))
                        {
                            handoffVerified = true;
                            verifiedJournalPath = journalPath;
                            handoffOldExpected = journal.OldSha256;
                            handoffNewExpected = journal.Sha256;
                        }
                    }
                }
            }
        }
        catch { /* unknown journal: age rule still guards */ }
        // Snapshot the stale update folders now, at startup,
        // before any new update check can create one: only
        // folders in this snapshot are swept, so a folder a
        // fresh update creates later is never raced.
        var staleUpdateDirs = new System.Collections.Generic.List<string>();
        try
        {
            if (System.IO.Directory.Exists(updatesRoot)
                && !IsReparse(updatesRoot)
                && !AtomicFile.HasReparseAncestor(
                    System.IO.Path.Combine(updatesRoot, "x")))
                foreach (string d in System.IO.Directory
                             .GetDirectories(updatesRoot))
                    if (UpdateGate.IsUpdateDirUnder(updatesRoot, d)
                        && !IsReparse(d) && DirStale(d, 1))
                        staleUpdateDirs.Add(d);
        }
        catch { /* sweep is best effort */ }
        // A journal is deleted only if its content is
        // still exactly what cleanup authorised: re-read
        // and re-hash immediately before deletion, so a
        // journal replaced by a newer update in between
        // (its rollback record) is never deleted on the
        // startup proof.
        bool JournalContentUnchanged(string path)
        {
            try
            {
                if (journalContentHash is null) return false;
                if (IsReparse(path)) return false;
                byte[] now = AtomicFile.ReadAllBytesCapped(
                    path, UpdateGate.MaxJournalBytes);
                string hash = Convert.ToHexString(
                    System.Security.Cryptography.SHA256
                        .HashData(now)).ToLowerInvariant();
                return string.Equals(hash, journalContentHash,
                    StringComparison.OrdinalIgnoreCase)
                    && UpdateGate.ParseUpdateJournal(now)
                        is not null;
            }
            catch { return false; }
        }
        System.Threading.Tasks.Task.Run(() =>
        {
            for (int attempt = 0; attempt < 30; attempt++)
            {
                bool done = true;
                try
                {
                    // Re-verify both hashes inside the task,
                    // immediately before the delete: a file
                    // swapped after the startup proof is not
                    // deleted on that proof.
                    if (handoffVerified
                        && oldExe is not null && currentExe is not null
                        && UpdateGate.IsOldExeBeside(currentExe, oldExe)
                        && System.IO.File.Exists(oldExe)
                        && !IsReparse(oldExe)
                        && handoffOldExpected is { Length: 64 }
                        && string.Equals(
                            UpdateGate.HashFile(oldExe),
                            handoffOldExpected,
                            StringComparison.OrdinalIgnoreCase)
                        && handoffNewExpected is { Length: 64 }
                        && string.Equals(
                            UpdateGate.HashFile(currentExe),
                            handoffNewExpected,
                            StringComparison.OrdinalIgnoreCase))
                        if (!AtomicFile.DeleteFileVerified(
                                oldExe, handoffOldExpected)
                            && System.IO.File.Exists(oldExe))
                            done = false;
                    // Journal-proven cleanup (either phase):
                    // the duplicate old/staged files go now
                    // that this copy proved it runs.
                    // Re-verify hash + reparse immediately
 // Before each delete (TOCTOU):
                    // a swapped leftover is not deleted on
                    // the startup proof.
                    foreach (var (f, expected) in new[]
                             {
                                 (journalOldPath,
                                     journalOldExpected),
                                 (journalTempPath,
                                     journalTempExpected),
                             })
                        if (f is not null
                            && System.IO.File.Exists(f)
                            && !IsReparse(f)
                            && (string.Equals(
                                    UpdateGate.HashFile(f),
                                    journalCurrentHash,
                                    StringComparison
                                        .OrdinalIgnoreCase)
                                || (expected is { Length: 64 }
                                    && string.Equals(
                                        UpdateGate.HashFile(f),
                                        expected,
                                        StringComparison
                                            .OrdinalIgnoreCase))))
                            if (!AtomicFile.DeleteFileVerified(f,
                                expected is { Length: 64 }
                                    && string.Equals(
                                        UpdateGate.HashFile(f),
                                        expected,
                                        StringComparison
                                            .OrdinalIgnoreCase)
                                    ? expected
                                    : journalCurrentHash ?? "")
                                && System.IO.File.Exists(f))
                                done = false;
                }
                catch { done = false; }
                try
                {
                    string? exeDir = System.IO.Path.GetDirectoryName(
                        currentExe ?? "");
                    if (exeDir is not null && currentExe is not null)
                        foreach (string f in System.IO.Directory.GetFiles(
                                     exeDir,
                                     System.IO.Path.GetFileName(currentExe)
                                         + ".old-*"))
                        {
                            if (!UpdateGate.IsOldExeBeside(currentExe, f)
                                || IsReparse(f) || !IsStale(f, 7)
                                || journalNames.Contains(
                                    System.IO.Path.GetFileName(f)))
                                continue;
                            // Deleted through a verified
                            // handle: reparse, directory and
                            // staleness are judged on the
                            // opened file, so a swap after
                            // the name check is not deleted
                            // on the stale proof.
                            if (!AtomicFile
                                    .DeleteStaleFileVerified(f,
                                        DateTime.UtcNow
                                            .AddDays(-7))
                                && System.IO.File.Exists(f)
                                && IsStale(f, 7))
                                done = false;
                        }
                }
                catch { }
                try
                {
                    // Staged .new leftovers from a crashed update
                    // are swept by their exact pattern too.
                    string? exeDir2 = System.IO.Path.GetDirectoryName(
                        currentExe ?? "");
                    if (exeDir2 is not null && currentExe is not null)
                        foreach (string f in System.IO.Directory.GetFiles(
                                     exeDir2,
                                     "." + System.IO.Path.GetFileName(currentExe)
                                         + ".new-*"))
                        {
                            if (!UpdateGate.IsStagedNewExeBeside(currentExe, f)
                                || IsReparse(f) || !IsStale(f, 7)
                                || journalNames.Contains(
                                    System.IO.Path.GetFileName(f)))
                                continue;
                            // Deleted through a verified
                            // handle: reparse, directory and
                            // staleness are judged on the
                            // opened file, so a swap after
                            // the name check is not deleted
                            // on the stale proof.
                            if (!AtomicFile
                                    .DeleteStaleFileVerified(f,
                                        DateTime.UtcNow
                                            .AddDays(-7))
                                && System.IO.File.Exists(f)
                                && IsStale(f, 7))
                                done = false;
                        }
                }
                catch { }
                try
                {
                    // Stale .ready proofs are swept by their
                    // exact pattern too.
                    string? exeDirR = System.IO.Path.GetDirectoryName(
                        currentExe ?? "");
                    if (exeDirR is not null && currentExe is not null)
                        foreach (string f in System.IO.Directory.GetFiles(
                                     exeDirR,
                                     "." + System.IO.Path.GetFileName(currentExe)
                                         + ".ready-*"))
                        {
                            string name = System.IO.Path.GetFileName(f);
                            string prefix = "." + System.IO.Path
                                .GetFileName(currentExe) + ".ready-";
                            if (name.Length != prefix.Length + 32
                                || !name[prefix.Length..]
                                    .All(char.IsAsciiHexDigit)
                                || IsReparse(f) || !IsStale(f, 7))
                                continue;
                            // Deleted through a verified
                            // handle: reparse, directory and
                            // staleness are judged on the
                            // opened file, so a swap after
                            // the name check is not deleted
                            // on the stale proof.
                            if (!AtomicFile
                                    .DeleteStaleFileVerified(f,
                                        DateTime.UtcNow
                                            .AddDays(-7))
                                && System.IO.File.Exists(f)
                                && IsStale(f, 7))
                                done = false;
                        }
                }
                catch { }
                try
                {
                    // Stale .update-lock swept by exact name
                    // only, week-old, never a fresh lock and
                    // never while a journal stands.
                    string? exeDirL = System.IO.Path.GetDirectoryName(
                        currentExe ?? "");
                    if (exeDirL is not null && currentExe is not null)
                    {
                        string lockPath = System.IO.Path.Combine(
                            exeDirL,
                            "." + System.IO.Path.GetFileName(currentExe)
                                + ".update-lock");
                        string journalPath = System.IO.Path.Combine(
                            exeDirL,
                            "." + System.IO.Path.GetFileName(currentExe)
                                + ".update-journal.json");
                        if (System.IO.File.Exists(lockPath)
                            && !IsReparse(lockPath)
                            && IsStale(lockPath, 7)
                            && !System.IO.File.Exists(journalPath))
                            AtomicFile.DeleteStaleFileVerified(
                                lockPath,
                                DateTime.UtcNow.AddDays(-7));
                    }
                }
                catch { }
                try
                {
                    string? exeDir3 = System.IO.Path.GetDirectoryName(
                        currentExe ?? "");
                    if (exeDir3 is not null && currentExe is not null)
                    {
                        string journal = System.IO.Path.Combine(exeDir3,
                            "." + System.IO.Path.GetFileName(currentExe)
                                + ".update-journal.json");
                        // A stale journal that still names
                        // existing old/staged files is the
                        // only rollback record: keep it.
                        bool journalNamesExisting =
                            journalNames.Any(n =>
                                System.IO.File.Exists(
                                    System.IO.Path.Combine(
                                        exeDir3, n)));
                        if (System.IO.File.Exists(journal)
                            && !IsReparse(journal)
                            && JournalContentUnchanged(journal)
                            && UpdateGate.CanSweepStaleJournal(
                                IsStale(journal, 7),
                                journalNamesExisting,
                                LiveUpdateLock,
                                verifiedJournalPath is not null
                                    || journalCleanupPath is not null,
                                AbandonedPreparedUpdate))
                            if (!AtomicFile.DeleteFileVerified(
                                    journal,
                                    journalContentHash ?? "")
                                && System.IO.File.Exists(journal))
                                done = false;
                    }
                }
                catch { done = false; }
                try
                {
                    if (handoffVerified && updateDir is not null
                        && !AtomicFile.HasReparseAncestor(
                            System.IO.Path.Combine(updateDir, "x"))
                        && UpdateGate.IsUpdateDirUnder(updatesRoot, updateDir)
                        && System.IO.Directory.Exists(updateDir)
                        && !IsReparse(updateDir)
                        && !UpdateGate.DeleteTreeSafely(updateDir))
                        done = false;
                    foreach (string d in staleUpdateDirs)
                    {
                        if (!System.IO.Directory.Exists(d)
                            || IsReparse(d)) continue;
                        // Staleness rechecked at delete time:
                        // a folder that gained a fresh file
                        // since the startup snapshot is not
                        // swept on the stale proof.
                        if (!DirStale(d, 1)) continue;
                        if (!UpdateGate.DeleteTreeSafely(d))
                            done = false;
                    }
                }
                catch { done = false; }
                if (done)
                {
                    // The child owns journal deletion, after
                    // the verified cleanup it authorised.
                    try
                    {
                        if (verifiedJournalPath is not null
                            && (oldExe is null
                                || !System.IO.File.Exists(oldExe))
                            && JournalContentUnchanged(
                                verifiedJournalPath))
                            AtomicFile.DeleteFileVerified(
                                verifiedJournalPath,
                                journalContentHash ?? "");
                        if (journalCleanupPath is not null
                            && (journalOldPath is null
                                || !System.IO.File.Exists(
                                    journalOldPath))
                            && (journalTempPath is null
                                || !System.IO.File.Exists(
                                    journalTempPath))
                            && JournalContentUnchanged(
                                journalCleanupPath))
                            AtomicFile.DeleteFileVerified(
                                journalCleanupPath,
                                journalContentHash ?? "");
                    }
                    catch { }
                    return;
                }
                System.Threading.Thread.Sleep(1000);
            }
        });
    }

    protected override void OnExit(ExitEventArgs e)
    {
        ReleaseSingleInstanceForUpdate();
        base.OnExit(e);
    }
}
