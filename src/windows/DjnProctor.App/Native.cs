using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using DjnProctor.Core;

namespace DjnProctor.App;

/// Windows-native blocking pieces. Everything here is best-effort and labelled
/// as such in the UI; an admin owner can defeat any of it (see honest limit).
public static class Native
{
    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);

    public static string? ForegroundProcessName() => ForegroundProcess()?.Name;

    /// <summary>The foreground process image, its exact PID, and its
    /// start time (UTC ticks, 0 if unreadable) — PID plus start time
    /// identifies one instance, PID alone can be reused.</summary>
    public static (string Name, int Pid, long StartTicksUtc)? ForegroundProcess()
    {
        try
        {
            var hwnd = GetForegroundWindow();
            if (hwnd == IntPtr.Zero) return null;
            GetWindowThreadProcessId(hwnd, out uint pid);
            if (pid == 0 || pid == (uint)Environment.ProcessId) return null;
            using var p = Process.GetProcessById((int)pid);
            long startTicks = 0;
            try { startTicks = p.StartTime.ToUniversalTime().Ticks; }
            catch { /* elevated/system process: start time unreadable */ }
            return (p.ProcessName + ".exe", (int)pid, startTicks);
        }
        catch { return null; }
    }

    /// <summary>Closes exactly the detected foreground instance, never
    /// every process sharing the name. The PID, image name, and start
    /// time must all still match, so a reused PID is never closed.
    /// Windows system processes are never closed, whatever a blocked
    /// list says; they can still be overlaid.</summary>
    public static bool CloseForegroundProcess(
        int pid, string expectedImageName, long expectedStartTicksUtc)
    {
        string own = Path.GetFileName(Environment.ProcessPath ?? "");
        if (pid == Environment.ProcessId || expectedStartTicksUtc == 0
            || !ProcessGuard.MayClose(expectedImageName, own)) return false;
        try
        {
            using var p = Process.GetProcessById(pid);
            if (!string.Equals(p.ProcessName + ".exe", expectedImageName,
                    StringComparison.OrdinalIgnoreCase)) return false;
            if (p.StartTime.ToUniversalTime().Ticks != expectedStartTicksUtc)
                return false;
            p.Kill();
            return true;
        }
        catch { return false; }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry32
    {
        public uint Size;
        public uint Usage;
        public uint ProcessId;
        public IntPtr DefaultHeapId;
        public uint ModuleId;
        public uint Threads;
        public uint ParentProcessId;
        public int PriClassBase;
        public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string ExeFile;
    }
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32FirstW(IntPtr snapshot, ref ProcessEntry32 entry);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32NextW(IntPtr snapshot, ref ProcessEntry32 entry);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);

    /// <summary>Closes the foreground instance and, first, a bounded
    /// set of its descendants (deepest first), so a launcher that
    /// spawned the real blocked app does not simply respawn it.
    /// Every candidate passes Core's ProcessGuard (accessibility and
    /// system tools are never closed, whatever the blocked list says)
    /// and is re-verified by PID + image + start time immediately
    /// before closing, so a reused PID is never closed.</summary>
    public static bool CloseForegroundTree(
        int pid, string expectedImageName, long expectedStartTicksUtc)
    {
        string own = Path.GetFileName(Environment.ProcessPath ?? "");
        if (pid == Environment.ProcessId || expectedStartTicksUtc == 0
            || !ProcessGuard.MayClose(expectedImageName, own)) return false;
        try
        {
            var snapshot = new List<ProcessGuard.ProcessInfo>();
            IntPtr handle = CreateToolhelp32Snapshot(0x2 /* SNAPPROCESS */, 0);
            if (handle != new IntPtr(-1))
            {
                try
                {
                    var entry = new ProcessEntry32
                    {
                        Size = (uint)Marshal.SizeOf<ProcessEntry32>(),
                        ExeFile = "",
                    };
                    if (Process32FirstW(handle, ref entry))
                    {
                        do
                        {
                            long startTicks = 0;
                            try
                            {
                                using var proc = Process.GetProcessById(
                                    (int)entry.ProcessId);
                                // PID reused between snapshot
                                // and this read:
                                // image must still match the
                                // snapshot entry, else the
                                // start time is unknown.
                                if (string.Equals(
                                        proc.ProcessName + ".exe",
                                        entry.ExeFile,
                                        StringComparison
                                            .OrdinalIgnoreCase))
                                    startTicks = proc.StartTime
                                        .ToUniversalTime().Ticks;
                            }
                            catch { /* unreadable: treated as unknown */ }
                            snapshot.Add(new ProcessGuard.ProcessInfo(
                                (int)entry.ProcessId,
                                (int)entry.ParentProcessId,
                                entry.ExeFile ?? "", startTicks));
                            entry.Size = (uint)Marshal.SizeOf<ProcessEntry32>();
                        } while (Process32NextW(handle, ref entry));
                    }
                }
                finally { CloseHandle(handle); }
            }
            foreach (var child in ProcessGuard.SelectKillableDescendants(
                         pid, expectedImageName,
                         expectedStartTicksUtc, snapshot, own,
                         Environment.ProcessId))
            {
                if (child.StartTicksUtc != 0)
                    CloseForegroundProcess(child.Pid, child.ImageName,
                        child.StartTicksUtc);
            }
        }
        catch { /* descendants are best effort; the root still closes */ }
        return CloseForegroundProcess(pid, expectedImageName,
            expectedStartTicksUtc);
    }

    // ---- window helpers: physical placement and attention without focus theft ----
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetWindowPos(IntPtr hWnd, IntPtr insertAfter,
        int x, int y, int cx, int cy, uint flags);

    /// <summary>Places a window by physical pixels, so a mixed-DPI
    /// multi-monitor overlay covers exactly its monitor whatever the
    /// process DPI awareness mode is.</summary>
    public static void PlaceWindowPhysical(
        IntPtr hWnd, System.Drawing.Rectangle physical)
    {
        if (hWnd == IntPtr.Zero) return;
        // SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW
        SetWindowPos(hWnd, IntPtr.Zero, physical.Left, physical.Top,
            physical.Width, physical.Height, 0x0004 | 0x0010 | 0x0040);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FlashInfo
    {
        public uint Size;
        public IntPtr Hwnd;
        public uint Flags;
        public uint Count;
        public uint Timeout;
    }
    [DllImport("user32.dll")] private static extern bool FlashWindowEx(ref FlashInfo info);

    /// <summary>Taskbar flash when no tray icon exists: attention
    /// without stealing focus from the session.</summary>
    public static void FlashWindow(IntPtr hWnd)
    {
        if (hWnd == IntPtr.Zero) return;
        var info = new FlashInfo
        {
            Size = (uint)Marshal.SizeOf<FlashInfo>(),
            Hwnd = hWnd,
            Flags = 0x2 | 0xC, // FLASHW_TRAY | FLASHW_TIMERNOFG
            Count = 3,
            Timeout = 0,
        };
        try { FlashWindowEx(ref info); } catch { }
    }

    /// <summary>Launches a verified update without inheriting admin
    /// rights when this process has them: runas /trustlevel drops to a
    /// restricted token. Without admin, a plain CreateProcess launch
    /// (no shell, so no installer detection) is already unelevated.</summary>
    public static Process? LaunchUnelevated(string path, string arguments = "")
    {
        if (IsAdmin())
        {
            string runas = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                "runas.exe");
            string inner = "\"" + path + "\""
                + (arguments.Length > 0 ? " " + arguments : "");
            return Process.Start(new ProcessStartInfo(runas,
                "/trustlevel:0x20000 " + inner)
                { UseShellExecute = false });
        }
        var psi = new ProcessStartInfo(path) { UseShellExecute = false };
        if (arguments.Length > 0) psi.Arguments = arguments;
        return Process.Start(psi);
    }

    // ---- virtual desktops: an overlay left on another desktop is
    // no overlay at all. Best effort via IVirtualDesktopManager;
    // any failure reports "current" so we never churn windows.
    [ComImport, Guid("A5CD92FF-29BE-454C-8D04-D82879FB3F1B"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IVirtualDesktopManager
    {
        [PreserveSig] int IsWindowOnCurrentVirtualDesktop(
            IntPtr topLevelWindow, out int onCurrentDesktop);
        [PreserveSig] int GetWindowDesktopId(
            IntPtr topLevelWindow, out Guid desktopId);
        [PreserveSig] int MoveWindowToDesktop(
            IntPtr topLevelWindow, ref Guid desktopId);
    }

    public static bool IsOnCurrentVirtualDesktop(IntPtr hWnd)
    {
        if (hWnd == IntPtr.Zero) return true;
        try
        {
            var type = Type.GetTypeFromCLSID(
                new Guid("AA509086-5CA9-4C25-8F95-589D3C07B48A"));
            if (type is null) return true;
            var manager = (IVirtualDesktopManager)Activator.CreateInstance(type)!;
            return manager.IsWindowOnCurrentVirtualDesktop(
                hWnd, out int onCurrent) != 0 || onCurrent != 0;
        }
        catch { return true; }
    }

    // ---- monitor DPI: Screen.Bounds are physical pixels, WPF wants DIP --
    [DllImport("user32.dll")] private static extern IntPtr MonitorFromPoint(
        System.Drawing.Point pt, uint dwFlags);
    [DllImport("shcore.dll")] private static extern int GetDpiForMonitor(
        IntPtr hMonitor, int dpiType, out uint dpiX, out uint dpiY);
    [DllImport("user32.dll")] private static extern uint GetDpiForSystem();

    /// <summary>DPI scale (1.0 = 96 dpi) of the monitor containing the
    /// centre of a physical-pixel rectangle.</summary>
    public static double DpiScaleForRect(System.Drawing.Rectangle physical)
    {
        try
        {
            var centre = new System.Drawing.Point(
                physical.Left + physical.Width / 2,
                physical.Top + physical.Height / 2);
            IntPtr monitor = MonitorFromPoint(centre, 2 /* nearest */);
            if (monitor != IntPtr.Zero
                && GetDpiForMonitor(monitor, 0, out uint dpiX, out _) == 0
                && dpiX > 0)
                return dpiX / 96.0;
        }
        catch { /* fall through to system DPI */ }
        try
        {
            uint dpi = GetDpiForSystem();
            if (dpi > 0) return dpi / 96.0;
        }
        catch { }
        return 1.0;
    }

    public static bool IsAdmin()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    // ---- hosts-file site blocking: clearly marked section, always removed ----
    // Section transforms live in Core (HostsFile) with a per-install token;
    // writes preserve every byte outside the section and restore the file's
    // ACL/attributes after the atomic replace, as far as Windows allows.
    /// <summary>The hosts file Windows actually reads: the Tcpip
    /// DataBasePath registry value when it names an absolute local
    /// folder, else the System32 default. A relative or network path
    /// is refused (PathInvalid) rather than written blindly.</summary>
    private static string? HostsPathOrNull()
    {
        object? value;
        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters");
            value = key?.GetValue("DataBasePath");
        }
        catch
        {
            // The value could not be read: that is not proof
            // it is absent, and the System32 default is
            // never substituted silently.
            return null;
        }
        // Absent value: the System32 default is the file
        // Windows reads.
        if (value is null)
            return Path.Combine(
                Environment.GetFolderPath(
                    Environment.SpecialFolder.System),
                "drivers", "etc", "hosts");
        // Present but unusable (non-string, empty, relative,
        // UNC, unexpandable) is invalid, never the default.
        if (value is not string raw) return null;
        string trimmed = raw.Trim();
        if (trimmed.Length >= 2 && trimmed[0] == '"'
            && trimmed[^1] == '"')
            trimmed = trimmed[1..^1].Trim();
        if (trimmed.Length == 0) return null;
        string expanded;
        try
        {
            expanded = Environment.ExpandEnvironmentVariables(
                trimmed);
        }
        catch { return null; }
        // An extended-length local path names the same
        // folder; judge the plain form.
        if (expanded.StartsWith(@"\\?\",
                StringComparison.Ordinal))
            expanded = expanded[4..];
        if (expanded.Contains('%')
            || !Path.IsPathFullyQualified(expanded)
            || expanded.StartsWith(@"\\",
                StringComparison.Ordinal))
            return null;
        try { return Path.Combine(expanded, "hosts"); }
        catch { return null; }
    }
    // One path for every read, write, and cleanup. When the
    // registry names an unusable folder the path is null and
    // every hosts operation refuses/unknown — the System32
    // default is never touched as a silent substitute.
    private static string? HostsPath => HostsPathOrNull();
    public static bool HostsPathValid => HostsPathOrNull() is not null;

    public enum HostsResult
    {
        Ok, MalformedSection, ContentMismatch, NoValidDomains, IoFailure,
        EncodingUnsupported, ReadOnlyFile, TooLarge, TokenInvalid,
        PathInvalid, ReparsePoint, OutsideMapping,
    }

    /// <summary>No .bak or .tmp is ever left in etc: stale artifacts of
    /// ours (an old backup name, orphaned atomic-write temps) are
    /// cleaned on every apply/remove. Best effort — a directory we
    /// cannot write to also cannot be cleaned, and the write itself
    /// will then fail honestly.</summary>
    private static void CleanupHostsArtifacts(string? fixedPath = null)
    {
        if ((fixedPath ?? HostsPath) is not { } path) return;
        try
        {
            string backup = path + ".djnproctor.bak";
            var info = new FileInfo(backup);
            // Only our own artifact is deleted: a link, or
            // a file owned by anyone but this account,
            // SYSTEM or Administrators, is left standing
            // (it may be another tool's or account's).
            if (info.Exists && info.LinkTarget is null
                && (info.Attributes
                    & FileAttributes.ReparsePoint) == 0
                && OwnedByUsOrSystem(info))
                File.Delete(backup);
        }
        catch { }
        AtomicFile.CleanupOrphanTemps(path);
        AtomicFile.CleanupRollbackTemps(path);
    }

    private static bool OwnedByUsOrSystem(FileInfo info)
    {
        if (!OperatingSystem.IsWindows()) return true;
        try
        {
            var owner = info.GetAccessControl()
                .GetOwner(typeof(System.Security.Principal
                    .SecurityIdentifier))
                as System.Security.Principal
                    .SecurityIdentifier;
            if (owner is null) return false;
            if (owner.Value is "S-1-5-18" or "S-1-5-32-544")
                return true;
            using var identity = System.Security.Principal
                .WindowsIdentity.GetCurrent();
            return identity.User is not null
                && owner.Value == identity.User.Value;
        }
        catch { return false; }
    }

    private static HostsResult WriteHosts(
        byte[] newBytes, string fixedPath,
        byte[]? expectedCurrent = null)
    {
        string path = fixedPath;
        try
        {
            System.Security.AccessControl.FileSecurity? acl = null;
            FileAttributes? attributes = null;
            bool existedBefore = File.Exists(path);
            if (existedBefore)
            {
                var info = new FileInfo(path);
                // Honest diagnosis: a read-only hosts file is not an
                // admin problem, and clearing the attribute silently
                // would be exactly the kind of hidden change we refuse.
                if ((info.Attributes & FileAttributes.ReadOnly) != 0)
                    return HostsResult.ReadOnlyFile;
                try
                {
                    acl = info.GetAccessControl();
                    attributes = info.Attributes;
                }
                catch
                {
                    // ACL that cannot be captured cannot be
                    // restored: report, never write blind.
                    return HostsResult.IoFailure;
                }
            }
            // Strict: parent must exist (never created silently),
            // no junction ancestor, rechecked before the move,
            // and a symlink at hosts itself is replaced as a
            // link, never followed. The current content is
            // revalidated immediately before the move: an
            // external edit that raced the transform refuses
            // the write (IoFailure) so the caller redoes the
            // transform on the new content instead of losing it.
            if (expectedCurrent is not null)
            {
                if (!AtomicFile.WriteNoFollowIfUnchanged(
                        path, newBytes, expectedCurrent))
                    return HostsResult.IoFailure;
            }
            else
                AtomicFile.WriteNoFollow(path, newBytes,
                    requireExistingDirectory: true,
                    rejectReparseAncestors: true);
            bool newHostsDaclFailed = false;
            bool aclRestoreFailed = false;
            try
            {
                if (acl is not null) new FileInfo(path).SetAccessControl(acl);
                else if (!existedBefore
                    && OperatingSystem.IsWindows())
                {
                    // A newly created hosts file gets the
                    // default hosts DACL (SYSTEM and
                    // Administrators full, Users read) and
                    // Administrators owner where privileged,
                    // never the restrictive temp ACL that
                    // would lock the DNS client out.
                    var def = new System.Security.AccessControl
                        .FileSecurity();
                    def.SetAccessRuleProtection(true, false);
                    foreach (string sid in new[]
                             { "S-1-5-18", "S-1-5-32-544" })
                        def.AddAccessRule(
                            new System.Security.AccessControl
                                .FileSystemAccessRule(
                                new System.Security.Principal
                                    .SecurityIdentifier(sid),
                                System.Security.AccessControl
                                    .FileSystemRights.FullControl,
                                System.Security.AccessControl
                                    .AccessControlType.Allow));
                    def.AddAccessRule(
                        new System.Security.AccessControl
                            .FileSystemAccessRule(
                            new System.Security.Principal
                                .SecurityIdentifier("S-1-5-32-545"),
                            System.Security.AccessControl
                                .FileSystemRights.Read,
                            System.Security.AccessControl
                                .AccessControlType.Allow));
                    try
                    {
                        def.SetOwner(
                            new System.Security.Principal
                                .SecurityIdentifier(
                                    "S-1-5-32-544"));
                    }
                    catch { /* owner needs privilege */ }
                    try { new FileInfo(path).SetAccessControl(def); }
                    catch { newHostsDaclFailed = true; }
                }
                if (attributes is not null) File.SetAttributes(path, attributes.Value);
            }
            catch { aclRestoreFailed = true; }
            // A new hosts file whose default DACL could not
            // be set still carries the restrictive temp ACL,
            // which can lock the DNS client out: that failure
            // is reported, never swallowed behind Ok.
            if (newHostsDaclFailed || aclRestoreFailed)
                return HostsResult.IoFailure;
            FlushDns();
            return HostsResult.Ok;
        }
        catch (UnauthorizedAccessException)
        {
            try
            {
                return File.Exists(path)
                    && (File.GetAttributes(path) & FileAttributes.ReadOnly) != 0
                    ? HostsResult.ReadOnlyFile : HostsResult.IoFailure;
            }
            catch { return HostsResult.IoFailure; }
        }
        catch { return HostsResult.IoFailure; }
        finally { CleanupHostsArtifacts(path); }
    }

    private static byte[] ReadHosts(string? fixedPath = null) =>
        (fixedPath ?? HostsPath) is { } path && File.Exists(path)
            // Read cap, not write cap: a section inside an
            // oversized hosts file can still be found and
            // removed; Core caps the written output.
            ? AtomicFile.ReadAllBytesCapped(path,
                HostsFile.MaxHostsReadBytes)
            : Array.Empty<byte>();

    private static HostsResult MapError(string? error) => error switch
    {
        "hosts_section_content_mismatch" => HostsResult.ContentMismatch,
        "hosts_encoding_unsupported" => HostsResult.EncodingUnsupported,
        "hosts_no_valid_domains" => HostsResult.NoValidDomains,
        "hosts_file_too_large" => HostsResult.TooLarge,
        "hosts_token_invalid" => HostsResult.TokenInvalid,
        "hosts_outside_mapping" => HostsResult.OutsideMapping,
        _ => HostsResult.MalformedSection,
    };

    /// <summary>Path safety before any read/write: the registry path
    /// must be usable and an existing hosts file must not be a
    /// symlink/reparse point (writing through it could land anywhere).</summary>
    private static HostsResult CheckHostsPath(
        string? fixedPath = null)
    {
        if (fixedPath is null && HostsPathOrNull() is null)
            return HostsResult.PathInvalid;
        try
        {
            if ((fixedPath ?? HostsPath) is { } path)
            {
                // The etc folder itself, its parents, or a
                // custom DataBasePath ancestor being a junction
                // redirects the write just as surely as a
                // linked hosts file.
                if (AtomicFile.HasReparseAncestor(path))
                    return HostsResult.ReparsePoint;
                if (File.Exists(path)
                    && (File.GetAttributes(path)
                        & FileAttributes.ReparsePoint) != 0)
                    return HostsResult.ReparsePoint;
            }
        }
        catch { return HostsResult.IoFailure; }
        return HostsResult.Ok;
    }

    /// <summary>Read-transform-write under a cross-process/
    /// account Global mutex, on one fixed path, with a change
    /// check: the file is re-read immediately before writing
    /// and the transform redone if another editor changed it
    /// in between, so their edit is preserved.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct HostsSecurityAttributes
    {
        public int Length;
        public IntPtr Descriptor;
        public bool InheritHandle;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode,
        SetLastError = true)]
    private static extern IntPtr CreateMutexW(
        ref HostsSecurityAttributes attributes,
        bool initialOwner, string name);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode,
        SetLastError = true)]
    private static extern IntPtr OpenMutexW(
        uint desiredAccess, bool inheritHandle, string name);

    // SYNCHRONIZE | MUTEX_MODIFY_STATE: exactly the wait
    // right the DACL grants Everyone. CreateMutexW and the
    // managed Mutex constructor request MUTEX_ALL_ACCESS,
    // which a second account is denied despite the DACL.
    private const uint MutexWaitAccess = 0x00100000 | 0x0001;

    private static Mutex? OpenHostsMutex()
    {
        IntPtr handle = OpenMutexW(MutexWaitAccess, false,
            @"Global\DjnProctor.Hosts");
        return handle == IntPtr.Zero ? null
            : new Mutex
            {
                SafeWaitHandle = new Microsoft.Win32.SafeHandles
                    .SafeWaitHandle(handle, ownsHandle: true),
            };
    }

    private static Mutex CreateHostsMutex(
        System.Security.AccessControl.MutexSecurity security)
    {
        // Existing mutex first, with wait access only.
        if (OpenHostsMutex() is { } existing) return existing;
        byte[] descriptor =
            security.GetSecurityDescriptorBinaryForm();
        IntPtr ptr = Marshal.AllocHGlobal(descriptor.Length);
        try
        {
            Marshal.Copy(descriptor, 0, ptr, descriptor.Length);
            var attributes = new HostsSecurityAttributes
            {
                Length = Marshal.SizeOf<HostsSecurityAttributes>(),
                Descriptor = ptr,
                InheritHandle = false,
            };
            IntPtr handle = CreateMutexW(
                ref attributes, false, @"Global\DjnProctor.Hosts");
            if (handle == IntPtr.Zero)
            {
                // Lost the create race: open the winner with
                // wait access instead of failing.
                if (OpenHostsMutex() is { } raced) return raced;
                throw new InvalidOperationException(
                    "CreateMutex failed.");
            }
            return new Mutex
            {
                SafeWaitHandle = new Microsoft.Win32.SafeHandles
                    .SafeWaitHandle(handle, ownsHandle: true),
            };
        }
        finally { Marshal.FreeHGlobal(ptr); }
    }

    private static HostsResult TransformHosts(
        Func<byte[], HostsFile.ByteResult> transform,
        Func<string, HostsResult>? tooLargeFallback = null)
    {
        // Cross-process/account lock: a named Global mutex
        // with an ACL every account can wait on, so two
        // installs (or two accounts) never transform hosts
        // at once. Bounded wait; abandoned counts as held.
        Mutex? mutex = null;
        bool held = false;
        try
        {
            try
            {
                var security = new System.Security.AccessControl
                    .MutexSecurity();
                // Complete descriptor in one SDDL: owner and
                // group are this account, DACL grants Everyone
                // wait/release only (Synchronize|Modify =
                // 0x100001; no ChangePermissions/TakeOwnership,
                // so nobody can re-ACL or own the lock), and
                // a low integrity label lets a
                // medium-integrity copy wait on a mutex an
                // elevated copy created. An access-only SDDL
                // with a label appended is not a complete
                // descriptor and was silently dropped before.
                string mySid;
                using (var identity = System.Security.Principal
                           .WindowsIdentity.GetCurrent())
                    mySid = identity.User?.Value
                        ?? throw new InvalidOperationException(
                            "No user SID.");
                security.SetSecurityDescriptorSddlForm(
                    "O:" + mySid + "G:" + mySid
                    + "D:P(A;;0x100001;;;WD)S:(ML;;NW;;;LW)",
                    System.Security.AccessControl
                        .AccessControlSections.All);
                mutex = CreateHostsMutex(security);
            }
            catch
            {
                // No all-access fallback: it requests rights
                // the DACL deliberately withholds. Wait-access
                // open is the only fallback.
                try { mutex = OpenHostsMutex(); }
                catch { mutex = null; }
            }
            // Mutex failure never continues without the
            // lock: an unlocked transform races another
            // account's section. A name squatted by another
            // account (a DACL withholding wait access, or a
            // holder who never releases) lands here or in
            // the bounded wait below as IoFailure: bounded
            // denial, never an unlocked write and never a
            // hang. The name alone cannot prove ownership,
            // so there is no safe takeover to attempt.
            if (mutex is null) return HostsResult.IoFailure;
            try
            {
                // Bounded wait: a squatter holding the
                // mutex is a bounded DoS, never a hang.
                held = mutex.WaitOne(
                    TimeSpan.FromSeconds(5));
            }
            catch (AbandonedMutexException) { held = true; }
            if (!held) return HostsResult.IoFailure;
            // One fixed path for the whole transform: the
            // registry value changing mid-transform cannot
            // split reads and writes across two files.
            string? fixedPath = HostsPathOrNull();
            if (fixedPath is null) return HostsResult.PathInvalid;
            var pathCheck = CheckHostsPath(fixedPath);
            if (pathCheck != HostsResult.Ok) return pathCheck;
            CleanupHostsArtifacts(fixedPath);
            for (int attempt = 0; attempt < 3; attempt++)
            {
                byte[] before;
                try { before = ReadHosts(fixedPath); }
                catch (InvalidDataException)
                {
                    // Past 64 MiB: streaming removal still
                    // works; apply stays honestly TooLarge.
                    return tooLargeFallback is not null
                        ? tooLargeFallback(fixedPath)
                        : HostsResult.TooLarge;
                }
                catch (Exception ex) when (
                    ex is UnauthorizedAccessException
                    or IOException)
                { return HostsResult.IoFailure; }
                var result = transform(before);
                if (!result.Ok) return MapError(result.Error);
                if (!result.Changed)
                    return result.Error switch
                    {
                        "hosts_no_valid_domains" =>
                            HostsResult.NoValidDomains,
                        "hosts_outside_mapping" =>
                            HostsResult.OutsideMapping,
                        "hosts_section_content_mismatch" =>
                            HostsResult.ContentMismatch,
                        _ => HostsResult.Ok,
                    };
                byte[] now;
                try { now = ReadHosts(fixedPath); }
                catch (InvalidDataException)
                { return HostsResult.TooLarge; }
                catch (Exception ex) when (
                    ex is UnauthorizedAccessException
                    or IOException)
                { return HostsResult.IoFailure; }
                if (!now.AsSpan().SequenceEqual(before)) continue;
                var recheck = CheckHostsPath(fixedPath);
                if (recheck != HostsResult.Ok) return recheck;
                var written = WriteHosts(result.Bytes!, fixedPath,
                    before);
                // External edit won the last-moment race:
                // redo the transform on its content.
                if (written == HostsResult.IoFailure
                    && attempt < 2)
                {
                    try
                    {
                        if (!ReadHosts(fixedPath).AsSpan()
                                .SequenceEqual(before))
                            continue;
                    }
                    catch { }
                }
                if (written != HostsResult.Ok) return written;
                // Post-write verify closes the last race
                // window honestly: if the file no longer
                // holds exactly what we wrote, an external
                // edit landed after the move and success
                // must not be claimed blindly.
                try
                {
                    if (!ReadHosts(fixedPath).AsSpan()
                            .SequenceEqual(result.Bytes!))
                        return HostsResult.IoFailure;
                }
                catch { return HostsResult.IoFailure; }
                if (result.Error
                    == "hosts_section_content_mismatch")
                    return HostsResult.ContentMismatch;
                if (result.Error == "hosts_outside_mapping")
                    return HostsResult.OutsideMapping;
                return result.Error == "hosts_no_valid_domains"
                    ? HostsResult.NoValidDomains : HostsResult.Ok;
            }
            return HostsResult.IoFailure;
        }
        catch { return HostsResult.IoFailure; }
        finally
        {
            if (held)
            {
                try { mutex?.ReleaseMutex(); } catch { }
            }
            mutex?.Dispose();
        }
    }
    /// <summary>Oversized hosts removal, streaming: temp
    /// beside hosts with restrictive ACL before bytes,
    /// target ACL before move, source hash revalidated
    /// before the move so an external edit is never lost
    /// silently. Mismatch discards the temp untouched.</summary>
    private static HostsResult StreamingRemoveHosts(
        string path, string token,
        IEnumerable<string>? expected)
    {
        string dir = Path.GetDirectoryName(path)!;
        string tmp = Path.Combine(dir,
            ".hosts." + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            var info = new FileInfo(path);
            if ((info.Attributes & FileAttributes.ReadOnly) != 0)
                return HostsResult.ReadOnlyFile;
            System.Security.AccessControl.FileSecurity? acl = null;
            FileAttributes? attributes = null;
            try { acl = info.GetAccessControl(); attributes = info.Attributes; }
            catch
            {
                // ACL that cannot be captured cannot be
                // restored: report, never write blind
                // (the in-memory path already refuses).
                return HostsResult.IoFailure;
            }
            string HashOf(string p)
            {
                using var stream = new FileStream(p,
                    FileMode.Open, FileAccess.Read,
                    FileShare.Read);
                return Convert.ToHexString(
                    System.Security.Cryptography.SHA256
                        .HashData(stream)).ToLowerInvariant();
            }
            // Retry on a source that changed under the
            // transform: redo on the new content
            // instead of losing the external edit or failing.
            (bool Ok, bool Changed, string? Error) result =
                (false, false, null);
            for (int attempt = 0; attempt < 3; attempt++)
            {
                var recheck = CheckHostsPath(path);
                if (recheck != HostsResult.Ok) return recheck;
                string beforeHash = HashOf(path);
                using (var input = new FileStream(path,
                           FileMode.Open, FileAccess.Read,
                           FileShare.Read))
                using (var output = new FileStream(tmp,
                           FileMode.CreateNew, FileAccess.Write,
                           FileShare.Delete))
                {
                    AtomicFile.RestrictTempAcl(tmp);
                    result = HostsFile.RemoveSectionStream(
                        input, output, token, expected);
                    output.Flush(flushToDisk: true);
                }
                if (!result.Ok) return MapError(result.Error);
                if (!result.Changed)
                    return result.Error
                        == "hosts_section_content_mismatch"
                        ? HostsResult.ContentMismatch
                        : HostsResult.Ok;
                string outputHash = HashOf(tmp);
                AtomicFile.CopyTargetAcl(path, tmp);
                var (moved, sourceChanged) =
                    AtomicFile.MoveIfUnchanged(path, tmp,
                        beforeHash, outputHash);
                if (moved) break;
                if (!sourceChanged || attempt == 2)
                    return HostsResult.IoFailure;
                try { if (File.Exists(tmp)) File.Delete(tmp); }
                catch { }
            }
            try
            {
                if (acl is not null)
                    new FileInfo(path).SetAccessControl(acl);
                if (attributes is not null)
                    File.SetAttributes(path, attributes.Value);
            }
            catch
            {
                // The removal landed but the original ACL
                // did not come back: that is reported as a
                // failure, never swallowed behind Ok.
                return HostsResult.IoFailure;
            }
            FlushDns();
            // A modified duplicate stays and is reported,
            // but the exact section's removal lands, exactly
            // as the in-memory transform.
            return result.Error
                == "hosts_section_content_mismatch"
                ? HostsResult.ContentMismatch
                : HostsResult.Ok;
        }
        catch (UnauthorizedAccessException)
        { return HostsResult.IoFailure; }
        catch { return HostsResult.IoFailure; }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); }
            catch { }
            CleanupHostsArtifacts(path);
        }
    }

    /// <summary>Presence past the 64 MiB read cap streams
    /// with the same marker rules; null is unknown.</summary>
    private static bool? PresenceStream(
        string path, Func<Stream, bool?> scan)
    {
        using var stream = new FileStream(path,
            FileMode.Open, FileAccess.Read, FileShare.Read);
        return scan(stream);
    }

    private static bool OversizedHosts(string path)
    {
        try
        {
            return new FileInfo(path).Length
                > HostsFile.MaxHostsReadBytes;
        }
        catch { return false; }
    }

    public static HostsResult ApplyHostsBlock(IEnumerable<string> domains, string token) =>
        TransformHosts(bytes => HostsFile.ApplyBytes(bytes, domains, token));

    /// <summary>Removes our section (duplicates/unterminated included)
    /// and sweeps shape-matching orphan DjnProctor sections. Content
    /// that was edited inside our section is refused, never deleted
    /// blindly. With no applied-domains record, our own token's section
    /// is removed as crash recovery.</summary>
    public static HostsResult RemoveHostsBlock(
        string token, IEnumerable<string>? expectedDomains)
    {
        try
        {
            var check = CheckHostsPath();
            if (check != HostsResult.Ok) return check;
            if (HostsPath is not { } path || !File.Exists(path)) return HostsResult.Ok;
        }
        catch { return HostsResult.IoFailure; }
        var expected = expectedDomains?.ToList();
        return TransformHosts(bytes => HostsFile.RemoveBytes(bytes, token,
            expected is { Count: > 0 } ? expected : null),
            fixedPath => StreamingRemoveHosts(
                fixedPath, token,
                expected is { Count: > 0 } ? expected : null));
    }

    public static bool HostsBlockPresent(string token)
    {
        try
        {
            if (CheckHostsPath() != HostsResult.Ok
                || HostsPath is not { } p || !File.Exists(p))
                return false;
            return OversizedHosts(p)
                ? PresenceStream(p, st =>
                    HostsFile.SectionPresentStream(st, token))
                    == true
                : HostsFile.SectionPresentBytes(
                    ReadHosts(), token);
        }
        catch { return false; }
    }

    /// <summary>A complete section carrying another install's
    /// token. It is never swept (it may be another account's live
    /// block); callers must warn explicitly instead of claiming
    /// removal.</summary>
    public static bool ForeignHostsSectionPresent(string token)
    {
        try
        {
            if (CheckHostsPath() != HostsResult.Ok
                || HostsPath is not { } p || !File.Exists(p))
                return false;
            return OversizedHosts(p)
                ? PresenceStream(p, st =>
                    HostsFile.ForeignSectionPresentStream(
                        st, token)) == true
                : HostsFile.ForeignSectionPresentBytes(
                    ReadHosts(), token);
        }
        catch { return false; }
    }

    /// <summary>Any DjnProctor section at all (ours, another install's,
    /// or pre-token), for the startup sweep decision.</summary>
    public static bool AnyHostsSectionPresent()
    {
        try
        {
            if (CheckHostsPath() != HostsResult.Ok
                || HostsPath is not { } p || !File.Exists(p))
                return false;
            return OversizedHosts(p)
                ? PresenceStream(p,
                    HostsFile.AnySectionPresentStream) == true
                : HostsFile.AnySectionPresentBytes(ReadHosts());
        }
        catch { return false; }
    }

    /// <summary>A pre-token section whose content did not match our
    /// shape, so the sweep left it: recognised so the user can be told.</summary>
    public static bool LegacyHostsBlockPresent()
    {
        try
        {
            if (CheckHostsPath() != HostsResult.Ok
                || HostsPath is not { } p || !File.Exists(p))
                return false;
            return OversizedHosts(p)
                ? PresenceStream(p,
                    HostsFile.LegacySectionPresentStream) == true
                : HostsFile.LegacySectionPresentBytes(ReadHosts());
        }
        catch { return false; }
    }

    /// <summary>True while our section is present with exactly the expected
    /// lines and no outside mapping bypasses it.</summary>
    public static bool HostsBlockIntact(IEnumerable<string> domains, string token)
    {
        try
        {
            return CheckHostsPath() == HostsResult.Ok
                && HostsPath is { } p && File.Exists(p)
                && HostsFile.SectionIntactBytes(ReadHosts(), domains, token);
        }
        catch { return false; }
    }

    /// <summary>Our section alone is exact, whatever outside
    /// mappings exist. False on any read failure.</summary>
    public static bool HostsSectionExact(IEnumerable<string> domains, string token)
    {
        try
        {
            return CheckHostsPath() == HostsResult.Ok
                && HostsPath is { } p && File.Exists(p)
                && HostsFile.SectionExactBytes(ReadHosts(), domains, token);
        }
        catch { return false; }
    }

    /// <summary>A pre-existing mapping for a blocked name outside
    /// our section, which applying the section cannot block.</summary>
    public static bool HostsOutsideMappingPresent(IEnumerable<string> domains)
    {
        try
        {
            return CheckHostsPath() == HostsResult.Ok
                && HostsPath is { } p && File.Exists(p)
                && HostsFile.HasOutsideMappingBytes(ReadHosts(), domains);
        }
        catch { return false; }
    }

    /// <summary>Token-aware bypass check: a mapping inside an
    /// old/foreign-token section counts, our own never does.</summary>
    public static bool HostsOutsideMappingPresent(
        IEnumerable<string> domains, string token)
    {
        try
        {
            return CheckHostsPath() == HostsResult.Ok
                && HostsPath is { } p && File.Exists(p)
                && HostsFile.HasOutsideMappingBytes(
                    ReadHosts(), domains, token);
        }
        catch { return false; }
    }

    /// <summary>Directed cleanup of an old-token/legacy section,
    /// only on the user's explicit instruction in Settings:
    /// shape-exact foreign sections are removed, edited content
    /// is refused and left for manual review.</summary>
    /// <summary>All hosts verdicts from one read and one
    /// parse, for the periodic check on a large hosts file.
    /// Null when the file cannot be read or is UTF-16/32.</summary>
    public static HostsFile.Verdict? HostsInspect(
        IEnumerable<string> domains, string token)
    {
        try
        {
            if (CheckHostsPath() != HostsResult.Ok) return null;
            if (HostsPath is not { } p || !File.Exists(p))
                return new HostsFile.Verdict(
                    false, false, false, false, false, false);
            return HostsFile.InspectBytes(
                ReadHosts(), domains, token);
        }
        catch { return null; }
    }

    public static HostsResult RemoveForeignHostsSections(string token) =>
        TransformHosts(bytes =>
            HostsFile.RemoveForeignShapeSectionsBytes(bytes, token));

    // ---- atomic executable replacement (update) ----
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode,
        SetLastError = true)]
    private static extern bool ReplaceFileW(
        string replacedFileName, string replacementFileName,
        string? backupFileName, uint replaceFlags,
        IntPtr exclude, IntPtr reserved);

    /// <summary>Atomically replaces <paramref name="target"/>
    /// with <paramref name="staged"/>, moving the original to
    /// <paramref name="backup"/> in the same operation: there
    /// is no window where the target name is missing. False on
    /// any failure, with the target left as it was.</summary>
    public static bool ReplaceFileAtomic(
        string target, string staged, string backup)
    {
        try
        {
            const uint REPLACEFILE_WRITE_THROUGH = 0x1;
            return ReplaceFileW(target, staged, backup,
                REPLACEFILE_WRITE_THROUGH, IntPtr.Zero, IntPtr.Zero);
        }
        catch { return false; }
    }

    [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    private static extern int DnsFlushResolverCache();

    private static void FlushDns()
    {
        try
        {
            if (DnsFlushResolverCache() != 0) return;
        }
        catch { /* fall through to ipconfig */ }
        try
        {
            // Absolute System32 path only, and never waited on: the
            // flush must not freeze the UI for seconds.
            string ipconfig = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                "ipconfig.exe");
            Process.Start(new ProcessStartInfo(ipconfig, "/flushdns")
                { CreateNoWindow = true, UseShellExecute = false });
        }
        catch { }
    }

    // ---- toast-above-lock setting ----
    // Honest scope: this registry value controls only whether toasts may
    // appear above the lock screen. It does not suppress desktop toasts,
    // and the UI names it as such. Recording/restoring the original value
    // (including its absence) is Store's job; these are the raw operations.
    private const string ToastKeyPath =
        @"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings";
    private const string ToastValueName = "NOC_GLOBAL_SETTING_ALLOW_TOASTS_ABOVE_LOCK";

    public enum RegistryRead { Absent, Present, Error }

    /// <summary>Distinguishes "value absent" from "read failed": only a
    /// known-absent original may later be restored by deletion.</summary>
    public static (RegistryRead Status, int Value) ReadToastAboveLockValue()
    {
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(ToastKeyPath);
            if (key is null) return (RegistryRead.Absent, 0);
            object? value = key.GetValue(ToastValueName, null);
            return value is int i
                ? (RegistryRead.Present, i)
                : value is null ? (RegistryRead.Absent, 0) : (RegistryRead.Error, 0);
        }
        catch { return (RegistryRead.Error, 0); }
    }

    /// <summary>Writes and reads back: true only when the registry
    /// verifiably holds the value, so callers never clear a restore
    /// record on an unconfirmed write.</summary>
    public static bool WriteToastAboveLockValue(int value)
    {
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(ToastKeyPath);
            key.SetValue(ToastValueName, value);
        }
        catch { return false; }
        var (status, read) = ReadToastAboveLockValue();
        return status == RegistryRead.Present && read == value;
    }

    public static bool DeleteToastAboveLockValue()
    {
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(ToastKeyPath, writable: true);
            key?.DeleteValue(ToastValueName, throwOnMissingValue: false);
        }
        catch { return false; }
        return ReadToastAboveLockValue().Status == RegistryRead.Absent;
    }

    // ---- boot/logon identity ----
    private static string? _bootId;

    /// <summary>Identity of this logon session, stored in a volatile
    /// registry key that vanishes at logoff/reboot. Deadlines set
    /// under another identity fall back to their capped wall form;
    /// the identity is never derived from the wall clock, so moving
    /// the clock cannot forge a same-boot deadline.</summary>
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(
        IntPtr token, int tokenInformationClass,
        IntPtr information, int length, out int returned);

    /// <summary>The logon session's authentication LUID: the
    /// same for every process of this logon, gone at logoff,
    /// and never derived from the wall clock. Null when the
    /// token cannot be read.</summary>
    private static string? LogonSessionId()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            IntPtr token = identity.Token;
            // TOKEN_STATISTICS: AuthenticationId (LUID) sits
            // after TokenId (LUID), 8 bytes in.
            int size = 64;
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                if (!GetTokenInformation(token, 10, buffer, size,
                        out _))
                    return null;
                long luid = Marshal.ReadInt64(buffer, 8);
                return "logon-" + luid.ToString("x16",
                    System.Globalization.CultureInfo.InvariantCulture);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        catch { return null; }
    }

    public static string BootId()
    {
        if (_bootId is not null) return _bootId;
        // The logon identity is volatile by nature; a registry
        // key that already exists non-volatile would survive
        // reboot and forge a same-boot deadline, so the token
        // decides first and the volatile key is only a fallback.
        if (LogonSessionId() is { } logon)
            return _bootId = logon;
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(
                @"Software\DjnProctor\BootSession",
                Microsoft.Win32.RegistryKeyPermissionCheck.ReadWriteSubTree,
                Microsoft.Win32.RegistryOptions.Volatile);
            if (key.GetValue("BootId") is string existing
                && existing.Length is >= 8 and <= 128)
                return _bootId = existing;
            string fresh = Guid.NewGuid().ToString("N");
            key.SetValue("BootId", fresh);
            return _bootId = fresh;
        }
        catch
        {
            // No volatile store: a per-process identity makes every
            // stored deadline take the capped wall fallback, which
            // is the safe direction.
            return _bootId = "process-" + Guid.NewGuid().ToString("N");
        }
    }

    // ---- hosts tri-state: a read failure is unknown, never a
    // manual removal ----
    public enum HostsPresence { Exact, NotExact, Unknown }
    public enum HostsSectionPresence { Present, Absent, Unknown }

    public static HostsPresence HostsSectionState(
        IEnumerable<string> domains, string token)
    {
        try
        {
            if (CheckHostsPath() != HostsResult.Ok)
                return HostsPresence.Unknown;
            if (HostsPath is not { } path || !File.Exists(path)) return HostsPresence.NotExact;
            return HostsFile.SectionExactBytes(ReadHosts(), domains, token)
                ? HostsPresence.Exact : HostsPresence.NotExact;
        }
        catch { return HostsPresence.Unknown; }
    }

    public static HostsSectionPresence HostsPresentState(string token)
    {
        try
        {
            if (CheckHostsPath() != HostsResult.Ok)
                return HostsSectionPresence.Unknown;
            if (HostsPath is not { } path || !File.Exists(path))
                return HostsSectionPresence.Absent;
            bool? present = OversizedHosts(path)
                ? PresenceStream(path, st =>
                    HostsFile.SectionPresentStream(st, token))
                : HostsFile.SectionPresentBytes(
                    ReadHosts(), token);
            return present switch
            {
                true => HostsSectionPresence.Present,
                false => HostsSectionPresence.Absent,
                null => HostsSectionPresence.Unknown,
            };
        }
        catch { return HostsSectionPresence.Unknown; }
    }

    public static HostsSectionPresence ForeignHostsSectionState(
        string token)
    {
        try
        {
            if (CheckHostsPath() != HostsResult.Ok)
                return HostsSectionPresence.Unknown;
            if (HostsPath is not { } path || !File.Exists(path))
                return HostsSectionPresence.Absent;
            bool? present = OversizedHosts(path)
                ? PresenceStream(path, st =>
                    HostsFile.ForeignSectionPresentStream(
                        st, token))
                : HostsFile.ForeignSectionPresentBytes(
                    ReadHosts(), token);
            return present switch
            {
                true => HostsSectionPresence.Present,
                false => HostsSectionPresence.Absent,
                null => HostsSectionPresence.Unknown,
            };
        }
        catch { return HostsSectionPresence.Unknown; }
    }

    public enum HostsBypass { No, Yes, Unknown }

    /// <summary>Bypass verdict from one read: unknown (read
    /// failure) is never a bypass and never a clean bill.</summary>
    public static HostsBypass HostsBypassState(
        IEnumerable<string> domains, string token)
    {
        try
        {
            if (CheckHostsPath() != HostsResult.Ok)
                return HostsBypass.Unknown;
            if (HostsPath is not { } path || !File.Exists(path))
                return HostsBypass.Unknown;
            byte[] bytes = ReadHosts();
            if (!HostsFile.SectionExactBytes(bytes, domains, token))
                return HostsBypass.Unknown;
            bool bypass =
                HostsFile.HasOutsideMappingBytes(bytes, domains, token)
                || !HostsFile.SectionIntactBytes(bytes, domains, token);
            return bypass ? HostsBypass.Yes : HostsBypass.No;
        }
        catch { return HostsBypass.Unknown; }
    }

    public static HostsSectionPresence AnyHostsSectionState()
    {
        try
        {
            if (CheckHostsPath() != HostsResult.Ok)
                return HostsSectionPresence.Unknown;
            if (HostsPath is not { } path || !File.Exists(path))
                return HostsSectionPresence.Absent;
            bool? present = OversizedHosts(path)
                ? PresenceStream(path,
                    HostsFile.AnySectionPresentStream)
                : HostsFile.AnySectionPresentBytes(ReadHosts());
            return present switch
            {
                true => HostsSectionPresence.Present,
                false => HostsSectionPresence.Absent,
                null => HostsSectionPresence.Unknown,
            };
        }
        catch { return HostsSectionPresence.Unknown; }
    }

    // ---- publisher signature ----
    public sealed record PublisherInfo(
        bool Signed, bool Trusted, string? Thumbprint, string? Subject);

    /// <summary>Authenticode state of a file: signed or not, trusted
    /// by WinVerifyTrust or not, and the signer identity. No key is
    /// invented; an unsigned build stays documented as unsigned.</summary>
    public static PublisherInfo PublisherOf(string path)
    {
        string? thumbprint = null;
        string? subject = null;
        bool signed = false;
        try
        {
            // CreateFromSignedFile is the only API that extracts the
            // Authenticode signer from a PE file; the certificate
            // loader loads certificate files, not signed executables.
#pragma warning disable SYSLIB0057
            using var cert = new System.Security.Cryptography.X509Certificates
                .X509Certificate2(
                    System.Security.Cryptography.X509Certificates
                        .X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            signed = true;
            thumbprint = cert.Thumbprint;
            subject = UpdateGate.SanitizePublisherSubject(cert.Subject);
        }
        catch { signed = false; }
        bool trusted = signed && WinVerifyTrustFile(path);
        return new PublisherInfo(signed, trusted, thumbprint, subject);
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint Size;
        public string FilePath;
        public IntPtr FileHandle;
        public IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint Size;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr FileInfo;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProvFlags;
        public uint UiContext;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(
        IntPtr hwnd, ref Guid actionId, ref WinTrustData data);

    private static bool WinVerifyTrustFile(string path)
    {
        var fileInfo = new WinTrustFileInfo
        {
            Size = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            FilePath = path,
        };
        IntPtr fileInfoPtr = Marshal.AllocHGlobal(
            Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
            var data = new WinTrustData
            {
                Size = (uint)Marshal.SizeOf<WinTrustData>(),
                UiChoice = 2, // WTD_UI_NONE
                RevocationChecks = 1, // WTD_REVOKE_WHOLECHAIN
                UnionChoice = 1, // WTD_CHOICE_FILE
                FileInfo = fileInfoPtr,
                StateAction = 1, // WTD_STATEACTION_VERIFY
                ProvFlags = 0x1000, // WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            int result = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            data.StateAction = 2; // WTD_STATEACTION_CLOSE
            WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            return result == 0;
        }
        catch { return false; }
        finally
        {
            Marshal.DestroyStructure<WinTrustFileInfo>(fileInfoPtr);
            Marshal.FreeHGlobal(fileInfoPtr);
        }
    }

    // ---- global hotkeys ----
    [DllImport("user32.dll")] public static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);
    [DllImport("user32.dll")] public static extern bool UnregisterHotKey(IntPtr hWnd, int id);
    public const uint MOD_CONTROL = 0x2, MOD_ALT = 0x1, MOD_NOREPEAT = 0x4000;
    public const int WM_HOTKEY = 0x0312;
}
