using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace DjnProctor.Core;

/// <summary>Wraps the data-document key with an OS secret store.
/// On Windows the app project implements this with DPAPI (CurrentUser);
/// Core itself never sees a platform secret store.</summary>
public interface IKeyWrapper
{
    byte[] Wrap(byte[] key);
    byte[] Unwrap(byte[] wrapped);
}

public sealed class BackupException : Exception
{
    public BackupException(string message) : base(message) { }
    public BackupException(string message, Exception inner) : base(message, inner) { }
}

/// <summary>AES-256-GCM helpers. Ciphertext layout: ciphertext ‖ 16-byte tag.</summary>
internal static class AesGcmBox
{
    public const int KeyBytes = 32;
    public const int NonceBytes = 12;
    public const int TagBytes = 16;

    public static byte[] Encrypt(byte[] key, byte[] nonce, byte[] plaintext, byte[]? aad)
    {
        // Ciphertext and tag in one allocation, encrypted
        // in place: no concat copy of a ceiling-sized body.
        var output = new byte[plaintext.Length + TagBytes];
        using var gcm = new AesGcm(key, TagBytes);
        gcm.Encrypt(nonce, plaintext,
            output.AsSpan(0, plaintext.Length),
            output.AsSpan(plaintext.Length), aad);
        return output;
    }

    /// <summary>Encrypts into a caller-owned buffer
    /// (ciphertext then tag): the export file buffer is
    /// filled directly, no cipher copy beside it.</summary>
    public static void EncryptInto(byte[] key, byte[] nonce,
        ReadOnlySpan<byte> plaintext, byte[]? aad,
        Span<byte> output)
    {
        using var gcm = new AesGcm(key, TagBytes);
        gcm.Encrypt(nonce, plaintext,
            output[..plaintext.Length],
            output[plaintext.Length..], aad);
    }

    /// <summary>Decrypts into a caller-owned buffer of
    /// exactly the plaintext length.</summary>
    public static void DecryptInto(byte[] key, byte[] nonce,
        ReadOnlySpan<byte> cipherAndTag, byte[]? aad,
        Span<byte> output)
    {
        using var gcm = new AesGcm(key, TagBytes);
        gcm.Decrypt(nonce, cipherAndTag[..^TagBytes],
            cipherAndTag[^TagBytes..], output, aad);
    }

    public static byte[] Decrypt(byte[] key, byte[] nonce,
        ReadOnlySpan<byte> cipherAndTag, byte[]? aad)
    {
        if (cipherAndTag.Length < TagBytes)
            throw new CryptographicException("Ciphertext too short.");
        // Spans, not slices: the ciphertext is never copied
        // just to separate it from its tag.
        var plain = new byte[cipherAndTag.Length - TagBytes];
        using var gcm = new AesGcm(key, TagBytes);
        gcm.Decrypt(nonce,
            cipherAndTag[..^TagBytes],
            cipherAndTag[^TagBytes..], plain, aad);
        return plain;
    }
}

/// <summary>Atomic file replacement: write a uniquely named temp file in
/// the same directory, flush it to disk (fsync), then rename over the
/// target. A crash leaves either the old file or the new one, never a
/// torn write.</summary>
/// <summary>Strict UTF-8: invalid sequences throw instead of
/// silently becoming U+FFFD inside a record.</summary>
public static class StrictUtf8
{
    private static readonly Encoding Strict =
        new UTF8Encoding(false, throwOnInvalidBytes: true);
    public static string GetString(byte[] bytes) => Strict.GetString(bytes);
    public static byte[] GetBytes(string text) => Strict.GetBytes(text);
}

public static class AtomicFile
{
    /// <summary>Atomic write that never follows a symlink at the
    /// target: a planted link is removed as a link and replaced
    /// by a regular file; its target is never touched. For the
    /// update journal, where following a link would write
    /// attacker-chosen content to an attacker-chosen path.</summary>
    /// <summary>True when any existing ancestor directory of
    /// the path is a reparse point (junction/symlink), checked
    /// up to <paramref name="maxLevels"/> levels (0 = to the
    /// root). The path itself is not checked.</summary>
    [System.Runtime.InteropServices.DllImport(
        "kernel32.dll", CharSet =
        System.Runtime.InteropServices.CharSet.Unicode,
        SetLastError = true)]
    private static extern Microsoft.Win32.SafeHandles
        .SafeFileHandle CreateFileW(
            string fileName, uint desiredAccess,
            uint shareMode, IntPtr securityAttributes,
            uint creationDisposition,
            uint flagsAndAttributes, IntPtr templateFile);

    [System.Runtime.InteropServices.DllImport(
        "kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(
        Microsoft.Win32.SafeHandles.SafeFileHandle file,
        out ByHandleFileInformation info);

    [System.Runtime.InteropServices.DllImport(
        "kernel32.dll", SetLastError = true)]
    private static extern bool SetFileInformationByHandle(
        Microsoft.Win32.SafeHandles.SafeFileHandle file,
        int fileInformationClass, ref int deleteFile,
        uint bufferSize);

    [System.Runtime.InteropServices.StructLayout(
        System.Runtime.InteropServices.LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    /// <summary>Deletes exactly the file whose SHA-256 was
    /// verified through the same open handle (Windows):
    /// GENERIC_READ|DELETE, no sharing, reparse point opened
    /// as itself and refused, hash read through the handle,
    /// then FileDispositionInfo deletes that handle's file.
    /// A swap after open cannot redirect the delete. The
    /// residual race is an ancestor directory swapped before
    /// open. Non-Windows fallback verifies then deletes by
    /// path and claims no such guarantee.</summary>
    public static bool DeleteFileVerified(
        string path, string expectedSha256Hex)
    {
        if (string.IsNullOrEmpty(path)
            || expectedSha256Hex is not { Length: 64 })
            return false;
        if (!OperatingSystem.IsWindows())
        {
            try
            {
                if (!File.Exists(path)
                    || (File.GetAttributes(path)
                        & FileAttributes.ReparsePoint) != 0)
                    return false;
                using var fs = File.OpenRead(path);
                string hash = Convert.ToHexString(
                    SHA256.HashData(fs)).ToLowerInvariant();
                if (!string.Equals(hash, expectedSha256Hex,
                        StringComparison.OrdinalIgnoreCase))
                    return false;
                File.Delete(path);
                return !File.Exists(path);
            }
            catch { return false; }
        }
        try
        {
            const uint GENERIC_READ = 0x80000000;
            const uint DELETE = 0x00010000;
            const uint OPEN_EXISTING = 3;
            const uint FILE_FLAG_OPEN_REPARSE_POINT =
                0x00200000;
            using var handle = CreateFileW(
                Path.GetFullPath(path),
                GENERIC_READ | DELETE, 0, IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (handle.IsInvalid) return false;
            if (!GetFileInformationByHandle(handle, out var info)
                || (info.FileAttributes
                    & (uint)FileAttributes.ReparsePoint) != 0
                || (info.FileAttributes
                    & (uint)FileAttributes.Directory) != 0)
                return false;
            // Hash through the handle itself: wrapping it in
            // an owning FileStream would close it before the
            // disposition call below (dead handle).
            long size = ((long)info.FileSizeHigh << 32)
                | info.FileSizeLow;
            using var hasher = IncrementalHash.CreateHash(
                HashAlgorithmName.SHA256);
            var buffer = new byte[81920];
            long offset = 0;
            while (offset < size)
            {
                int want = (int)Math.Min(buffer.Length,
                    size - offset);
                int got = RandomAccess.Read(handle,
                    buffer.AsSpan(0, want), offset);
                if (got <= 0) return false;
                hasher.AppendData(buffer, 0, got);
                offset += got;
            }
            string hash = Convert.ToHexString(
                hasher.GetHashAndReset()).ToLowerInvariant();
            if (!string.Equals(hash, expectedSha256Hex,
                    StringComparison.OrdinalIgnoreCase))
                return false;
            int deleteFile = 1;
            // FileDispositionInfo = 4.
            return SetFileInformationByHandle(
                handle, 4, ref deleteFile, sizeof(int));
        }
        catch { return false; }
    }

    /// <summary>Deletes a stale file through a verified
    /// handle (Windows): opened with DELETE access and no
    /// sharing, the reparse point opened as itself, and
    /// not-a-directory plus the last-write time are judged
    /// from the handle's own information before
    /// FileDispositionInfo deletes that handle's file. A
    /// file swapped in after the caller's name/age check
    /// is judged as itself -- fresh or a link, it stays.
    /// The residual race is an ancestor directory swapped
    /// before open. Non-Windows fallback checks then
    /// deletes by path and claims no such guarantee.
    /// Returns true only when the file was deleted.</summary>
    public static bool DeleteStaleFileVerified(
        string path, DateTime cutoffUtc)
    {
        if (string.IsNullOrEmpty(path)) return false;
        if (!OperatingSystem.IsWindows())
        {
            try
            {
                if (!File.Exists(path)
                    || (File.GetAttributes(path)
                        & (FileAttributes.ReparsePoint
                            | FileAttributes.Directory)) != 0
                    || File.GetLastWriteTimeUtc(path)
                        >= cutoffUtc)
                    return false;
                using (var stream = new FileStream(path,
                           FileMode.Open, FileAccess.Read,
                           FileShare.None)) { }
                File.Delete(path);
                return !File.Exists(path);
            }
            catch { return false; }
        }
        try
        {
            const uint GENERIC_READ = 0x80000000;
            const uint DELETE = 0x00010000;
            const uint OPEN_EXISTING = 3;
            const uint FILE_FLAG_OPEN_REPARSE_POINT =
                0x00200000;
            using var handle = CreateFileW(
                Path.GetFullPath(path),
                GENERIC_READ | DELETE, 0, IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (handle.IsInvalid) return false;
            if (!GetFileInformationByHandle(handle, out var info)
                || (info.FileAttributes
                    & (uint)FileAttributes.ReparsePoint) != 0
                || (info.FileAttributes
                    & (uint)FileAttributes.Directory) != 0)
                return false;
            // LastWriteTime is a FILETIME (100ns ticks
            // since 1601), judged on the opened file.
            long cutoffFileTime = cutoffUtc.ToFileTimeUtc();
            if (info.LastWriteTime >= cutoffFileTime)
                return false;
            int deleteFile = 1;
            // FileDispositionInfo = 4.
            return SetFileInformationByHandle(
                handle, 4, ref deleteFile, sizeof(int));
        }
        catch { return false; }
    }

    public static bool HasReparseAncestor(string path,
        int maxLevels = 0)
    {
        string? dir = Path.GetDirectoryName(Path.GetFullPath(path));
        int levels = 0;
        while (dir is not null && (maxLevels == 0 || levels < maxLevels))
        {
            try
            {
                var info = new DirectoryInfo(dir);
                if (info.Exists
                    && (info.Attributes
                        & FileAttributes.ReparsePoint) != 0)
                    return true;
            }
            catch { return true; }
            dir = Path.GetDirectoryName(dir);
            levels++;
        }
        return false;
    }

    /// <summary>Default form also rejects junction/symlink
    /// ancestors, rechecked immediately before the move: a
    /// junction swapped in after load must not redirect the
    /// write.</summary>
    public static void WriteNoFollow(string path, byte[] bytes) =>
        WriteNoFollow(path, bytes, requireExistingDirectory: false,
            rejectReparseAncestors: true);

    /// <summary>Strict form for sensitive paths (hosts, update
    /// journal): the parent must already exist — a custom path
    /// is never created silently — and no ancestor may be a
    /// junction/symlink, rechecked immediately before the
    /// atomic move so a swap after the first check is caught.</summary>
    public static void WriteNoFollow(string path, byte[] bytes,
        bool requireExistingDirectory, bool rejectReparseAncestors)
    {
        string full = Path.GetFullPath(path);
        string dir = Path.GetDirectoryName(full)!;
        if (requireExistingDirectory && !Directory.Exists(dir))
            throw new DirectoryNotFoundException(
                "The destination directory does not exist.");
        if (rejectReparseAncestors && HasReparseAncestor(full))
            throw new IOException(
                "The destination path passes through a link.");
        Directory.CreateDirectory(dir);
        string tmp = Path.Combine(dir,
            "." + Path.GetFileName(full) + "."
            + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            // The temp stays held open (share read/delete) until
            // after the move, so orphan cleanup's exclusive-open
            // probe can never delete a live temp.
            using var stream = new FileStream(tmp, FileMode.CreateNew,
                FileAccess.Write, FileShare.Delete);
            // Restrictive ACL before any byte lands: the temp
            // never sits readable under a broad directory ACL
            // while it holds document/key material. The
            // target ACL is applied later, before the move.
            if (OperatingSystem.IsWindows())
            {
                try
                {
                    var restrictive =
                        new System.Security.AccessControl.FileSecurity();
                    restrictive.SetAccessRuleProtection(true, false);
                    foreach (var sidType in new[]
                             {
                                 System.Security.Principal
                                     .WellKnownSidType.LocalSystemSid,
                                 System.Security.Principal
                                     .WellKnownSidType
                                     .BuiltinAdministratorsSid,
                             })
                        restrictive.AddAccessRule(
                            new System.Security.AccessControl
                                .FileSystemAccessRule(
                                new System.Security.Principal
                                    .SecurityIdentifier(sidType, null),
                                System.Security.AccessControl
                                    .FileSystemRights.FullControl,
                                System.Security.AccessControl
                                    .AccessControlType.Allow));
                    var me = System.Security.Principal
                        .WindowsIdentity.GetCurrent().User;
                    if (me is not null)
                        restrictive.AddAccessRule(
                            new System.Security.AccessControl
                                .FileSystemAccessRule(me,
                                System.Security.AccessControl
                                    .FileSystemRights.FullControl,
                                System.Security.AccessControl
                                    .AccessControlType.Allow));
                    new FileInfo(tmp).SetAccessControl(restrictive);
                }
                catch { /* best-effort on exotic volumes */ }
            }
            stream.Write(bytes, 0, bytes.Length);
            stream.Flush(flushToDisk: true);
            var info = new FileInfo(full);
            bool isLink = info.LinkTarget is not null
                || (File.Exists(full)
                    && (info.Attributes & FileAttributes.ReparsePoint) != 0);
            FileAttributes? attributes = null;
            System.Security.AccessControl.FileSecurity? acl = null;
            if (!isLink && File.Exists(full))
            {
                if ((info.Attributes & FileAttributes.ReadOnly) != 0)
                    throw new UnauthorizedAccessException(
                        "The existing file is read-only; it was not overwritten.");
                attributes = info.Attributes;
                if (OperatingSystem.IsWindows())
                {
                    try { acl = info.GetAccessControl(); }
                    catch { /* ACL preservation is best-effort */ }
                }
            }
            if (acl is not null && OperatingSystem.IsWindows())
            {
                try
                {
                    var daclOnly = new System.Security.AccessControl.FileSecurity();
                    daclOnly.SetSecurityDescriptorSddlForm(
                        acl.GetSecurityDescriptorSddlForm(
                            System.Security.AccessControl.AccessControlSections.Access),
                        System.Security.AccessControl.AccessControlSections.Access);
                    new FileInfo(tmp).SetAccessControl(daclOnly);
                }
                catch { /* best-effort */ }
                try { new FileInfo(tmp).SetAccessControl(acl); }
                catch { /* owner preservation needs privilege */ }
            }
            if (rejectReparseAncestors && HasReparseAncestor(full))
                throw new IOException(
                    "The destination path passes through a link.");
            // Move-overwrite replaces the link itself in one
            // operation: no window where the target is missing,
            // and the link's target is never written through.
            File.Move(tmp, full, overwrite: true);
            if (attributes is not null)
            {
                try { File.SetAttributes(full, attributes.Value); }
                catch { /* best-effort */ }
            }
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); }
            catch { /* best effort */ }
        }
    }

    /// <summary>Atomic write; never follows a symlink at the
    /// target (a planted link is replaced as a link, its target
    /// untouched). Decision for every caller, exports
    /// included.</summary>
    public static void WriteAllBytes(string path, byte[] bytes) =>
        WriteNoFollow(path, bytes);

    /// <summary>Export write to a user-chosen destination: a
    /// legitimate junction ancestor (Documents redirected to
    /// OneDrive is the normal case) is the folder the user
    /// picked in the save dialog, so ancestors are not
    /// rejected here — sensitive internal paths keep the
    /// strict form. The target link itself is still replaced,
    /// never followed, the write is still atomic, and orphan
    /// temps from a crashed earlier export to this same path
    /// are swept first.</summary>
    public static void WriteExportBytes(string path, byte[] bytes)
    {
        CleanupOrphanTemps(path);
        WriteNoFollow(path, bytes,
            requireExistingDirectory: false,
            rejectReparseAncestors: false);
    }

    /// <summary>Streaming export write (PDF): the writer
    /// fills a temp beside the destination named in the
    /// orphan-temp pattern, restrictive ACL before bytes,
    /// target ACL/attributes preserved, read-only target
    /// refused, a target link replaced atomically by the
    /// move (never deleted first, never followed), and the
    /// landed file hash-verified against the temp.</summary>
    public static void WriteExportStream(
        string path, Action<Stream> write)
    {
        CleanupOrphanTemps(path);
        string full = Path.GetFullPath(path);
        string dir = Path.GetDirectoryName(full)!;
        Directory.CreateDirectory(dir);
        string tmp = Path.Combine(dir,
            "." + Path.GetFileName(full) + "."
            + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var stream = new FileStream(tmp,
                       FileMode.CreateNew, FileAccess.Write,
                       FileShare.Delete))
            {
                RestrictTempAcl(tmp);
                write(stream);
                stream.Flush(flushToDisk: true);
            }
            var info = new FileInfo(full);
            bool isLink = info.LinkTarget is not null
                || (info.Exists
                    && (info.Attributes
                        & FileAttributes.ReparsePoint) != 0);
            FileAttributes? attributes = null;
            if (!isLink && info.Exists)
            {
                if ((info.Attributes
                        & FileAttributes.ReadOnly) != 0)
                    throw new UnauthorizedAccessException(
                        "The existing file is read-only; "
                        + "it was not overwritten.");
                attributes = info.Attributes;
                CopyTargetAcl(full, tmp);
            }
            string tmpHash = UpdateGate.HashFile(tmp);
            File.Move(tmp, full, overwrite: true);
            if (!string.Equals(UpdateGate.HashFile(full),
                    tmpHash, StringComparison.OrdinalIgnoreCase))
                throw new IOException(
                    "The exported file did not verify "
                    + "after the move.");
            if (attributes is not null)
            {
                try { File.SetAttributes(full, attributes.Value); }
                catch { /* best-effort */ }
            }
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); }
            catch { /* best effort */ }
        }
    }

    /// <summary>Deletes orphaned rollback copies
    /// ("&lt;target&gt;.rollback-&lt;32hex&gt;") from a crash
    /// inside MoveIfUnchanged: exact pattern only, old
    /// enough, not a link, provably unheld.</summary>
    public static int CleanupRollbackTemps(string targetPath) =>
        CleanupRollbackTemps(targetPath,
            TimeSpan.FromMinutes(10));

    public static int CleanupRollbackTemps(
        string targetPath, TimeSpan minAge)
    {
        try
        {
            string full = Path.GetFullPath(targetPath);
            string dir = Path.GetDirectoryName(full)!;
            if (!Directory.Exists(dir)) return 0;
            string prefix = Path.GetFileName(full)
                + ".rollback-";
            int removed = 0;
            foreach (var file in Directory.GetFiles(
                         dir, prefix + "*"))
            {
                string name = Path.GetFileName(file);
                string suffix = name[prefix.Length..];
                if (suffix.Length != 32
                    || !suffix.All(char.IsAsciiHexDigit))
                    continue;
                try
                {
                    var info = new FileInfo(file);
                    if ((info.Attributes
                            & FileAttributes.ReparsePoint) != 0)
                        continue;
                    if (DateTime.UtcNow
                            - info.LastWriteTimeUtc < minAge)
                        continue;
                    try
                    {
                        using var probe = new FileStream(file,
                            FileMode.Open, FileAccess.ReadWrite,
                            FileShare.None);
                    }
                    catch (IOException) { continue; }
                    catch (UnauthorizedAccessException)
                    { continue; }
                    File.Delete(file);
                    removed++;
                }
                catch { /* best effort */ }
            }
            return removed;
        }
        catch { return 0; }
    }

    /// <summary>Atomic write that revalidates the current
    /// content immediately before the move: if the file
    /// changed since <paramref name="expectedCurrent"/> was
    /// read (an external editor raced the transform), nothing
    /// is written and false returns so the caller redoes the
    /// transform on the new content instead of losing the
    /// external edit.</summary>
    public static bool WriteNoFollowIfUnchanged(
        string path, byte[] bytes, byte[] expectedCurrent)
    {
        string full = Path.GetFullPath(path);
        string dir = Path.GetDirectoryName(full)!;
        if (!Directory.Exists(dir))
            throw new DirectoryNotFoundException(
                "The destination directory does not exist.");
        if (HasReparseAncestor(full))
            throw new IOException(
                "The destination path passes through a link.");
        string tmp = Path.Combine(dir,
            "." + Path.GetFileName(full) + "."
            + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using var stream = new FileStream(tmp,
                FileMode.CreateNew, FileAccess.Write,
                FileShare.Delete);
            // Temp ACL before bytes and target ACL before
            // move, unified with WriteNoFollow (hosts temp
            // never sits wider than the hosts file).
            RestrictTempAcl(tmp);
            stream.Write(bytes, 0, bytes.Length);
            stream.Flush(flushToDisk: true);
            CopyTargetAcl(full, tmp);
            // Revalidate at the last moment before the move.
            byte[] current = File.Exists(full)
                ? ReadAllBytesCapped(full, 64L * 1024 * 1024)
                : Array.Empty<byte>();
            if (!current.AsSpan().SequenceEqual(expectedCurrent))
                return false;
            if (HasReparseAncestor(full))
                throw new IOException(
                    "The destination path passes through a link.");
            File.Move(tmp, full, overwrite: true);
            // Post-move verification: what landed
            // is exactly the bytes written, or the caller
            // hears about it instead of assuming.
            byte[] landed = ReadAllBytesCapped(full,
                64L * 1024 * 1024);
            if (!landed.AsSpan().SequenceEqual(bytes))
                throw new IOException(
                    "The written file did not verify after the move.");
            return true;
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); }
            catch { /* best effort */ }
        }
    }

    /// <summary>Streaming-transform landing:
    /// revalidate the source hash, reparse state, and
    /// read-only flag at the last moment, move the prepared
    /// temp over it, then verify the landed hash. A source
    /// that changed under the transform returns
    /// SourceChanged so the caller redoes the transform on
    /// the new content instead of losing the external edit.
    /// The temp is consumed only on a landed move.</summary>
    public static (bool Moved, bool SourceChanged)
        MoveIfUnchanged(string path, string tmp,
            string expectedSourceHash, string outputHash)
    {
        string full = Path.GetFullPath(path);
        if (HasReparseAncestor(full))
            throw new IOException(
                "The destination path passes through a link.");
        var info = new FileInfo(full);
        if (info.Exists
            && (info.Attributes
                & FileAttributes.ReparsePoint) != 0)
            throw new IOException(
                "The destination is a link.");
        if (info.Exists
            && (info.Attributes & FileAttributes.ReadOnly) != 0)
            throw new UnauthorizedAccessException(
                "The destination is read-only.");
        string currentHash = info.Exists
            ? UpdateGate.HashFile(full)
            : Convert.ToHexString(SHA256.HashData(
                Array.Empty<byte>())).ToLowerInvariant();
        if (!string.Equals(currentHash, expectedSourceHash,
                StringComparison.OrdinalIgnoreCase))
            return (false, true);
        if (HasReparseAncestor(full))
            throw new IOException(
                "The destination path passes through a link.");
        // The temp itself is verified before the target is
 // Touched: a swapped or linked temp
        // never lands, and a landed mismatch rolls the old
        // target back instead of destroying it.
        var tmpInfo = new FileInfo(tmp);
        if (!tmpInfo.Exists
            || tmpInfo.LinkTarget is not null
            || (tmpInfo.Attributes
                & FileAttributes.ReparsePoint) != 0
            || HasReparseAncestor(Path.GetFullPath(tmp)))
            throw new IOException(
                "The prepared file is missing or a link.");
        if (!string.Equals(UpdateGate.HashFile(tmp),
                outputHash, StringComparison.OrdinalIgnoreCase))
            throw new IOException(
                "The prepared file does not verify; "
                + "the destination was not touched.");
        string? backup = null;
        if (info.Exists)
        {
            backup = full + ".rollback-"
                + Guid.NewGuid().ToString("N");
            File.Copy(full, backup, overwrite: false);
            // The rollback copy never sits under a wider
            // ACL than the target it mirrors.
            RestrictTempAcl(backup);
            CopyTargetAcl(full, backup);
        }
        try
        {
            File.Move(tmp, full, overwrite: true);
            string landedHash = UpdateGate.HashFile(full);
            if (!string.Equals(landedHash, outputHash,
                    StringComparison.OrdinalIgnoreCase))
                throw new IOException(
                    "The written file did not verify "
                    + "after the move.");
        }
        catch
        {
            // Roll back: the old target returns exactly.
            try
            {
                if (backup is not null && File.Exists(backup))
                    File.Move(backup, full, overwrite: true);
                else if (backup is null && File.Exists(full))
                    File.Delete(full);
            }
            catch { /* surface the original failure */ }
            throw;
        }
        finally
        {
            try
            {
                if (backup is not null && File.Exists(backup))
                    File.Delete(backup);
            }
            catch { /* best effort */ }
        }
        return (true, false);
    }

    public static void RestrictTempAcl(string tmp)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            var restrictive =
                new System.Security.AccessControl.FileSecurity();
            restrictive.SetAccessRuleProtection(true, false);
            foreach (var sidType in new[]
                     {
                         System.Security.Principal
                             .WellKnownSidType.LocalSystemSid,
                         System.Security.Principal
                             .WellKnownSidType
                             .BuiltinAdministratorsSid,
                     })
                restrictive.AddAccessRule(
                    new System.Security.AccessControl
                        .FileSystemAccessRule(
                        new System.Security.Principal
                            .SecurityIdentifier(sidType, null),
                        System.Security.AccessControl
                            .FileSystemRights.FullControl,
                        System.Security.AccessControl
                            .AccessControlType.Allow));
            var me = System.Security.Principal
                .WindowsIdentity.GetCurrent().User;
            if (me is not null)
                restrictive.AddAccessRule(
                    new System.Security.AccessControl
                        .FileSystemAccessRule(me,
                        System.Security.AccessControl
                            .FileSystemRights.FullControl,
                        System.Security.AccessControl
                            .AccessControlType.Allow));
            new FileInfo(tmp).SetAccessControl(restrictive);
        }
        catch { /* best-effort on exotic volumes */ }
    }

    public static void CopyTargetAcl(string target, string tmp)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            var info = new FileInfo(target);
            if (!info.Exists
                || info.LinkTarget is not null
                || (info.Attributes
                    & FileAttributes.ReparsePoint) != 0)
                return;
            var acl = info.GetAccessControl();
            var daclOnly =
                new System.Security.AccessControl.FileSecurity();
            daclOnly.SetSecurityDescriptorSddlForm(
                acl.GetSecurityDescriptorSddlForm(
                    System.Security.AccessControl
                        .AccessControlSections.Access),
                System.Security.AccessControl
                    .AccessControlSections.Access);
            new FileInfo(tmp).SetAccessControl(daclOnly);
            try { new FileInfo(tmp).SetAccessControl(acl); }
            catch { /* owner needs privilege */ }
            // Mandatory integrity label lives in the SACL:
            // GetAccessControl does not return it, so read
            // and restore the label section explicitly
            // where privilege allows. A label that cannot
            // be read is not invented; the DACL above is
            // already restored either way.
            try
            {
                var withLabel = info.GetAccessControl(
                    System.Security.AccessControl
                        .AccessControlSections.Audit);
                string sddl = withLabel
                    .GetSecurityDescriptorSddlForm(
                        System.Security.AccessControl
                            .AccessControlSections.Audit);
                if (sddl.Contains("S:"))
                {
                    var labelOnly = new System.Security
                        .AccessControl.FileSecurity();
                    labelOnly.SetSecurityDescriptorSddlForm(
                        sddl,
                        System.Security.AccessControl
                            .AccessControlSections.Audit);
                    new FileInfo(tmp)
                        .SetAccessControl(labelOnly);
                }
            }
            catch { /* SACL needs privilege */ }
        }
        catch { /* best-effort */ }
    }

    /// <summary>Streaming capped copy: never loads the whole
    /// file, refuses past the cap, temp ACL before bytes.</summary>
    public static void CopyCapped(
        string source, string destination, long maxBytes)
    {
        var src = new FileInfo(source);
        if (!src.Exists) throw new FileNotFoundException(source);
        if (src.LinkTarget is not null
            || (src.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Refusing to copy through a link.");
        if (src.Length > maxBytes)
            throw new InvalidDataException(
                "File exceeds the size limit.");
        string full = Path.GetFullPath(destination);
 // The destination side is judged too:
        // no link ancestor redirecting the copy, no link
        // or read-only destination silently replaced.
        if (HasReparseAncestor(full))
            throw new IOException(
                "The destination path passes through a link.");
        var destInfo = new FileInfo(full);
        if (destInfo.Exists
            && (destInfo.LinkTarget is not null
                || (destInfo.Attributes
                    & FileAttributes.ReparsePoint) != 0))
            throw new IOException(
                "The destination is a link.");
        if (destInfo.Exists
            && (destInfo.Attributes
                & FileAttributes.ReadOnly) != 0)
            throw new UnauthorizedAccessException(
                "The destination is read-only.");
        string dir = Path.GetDirectoryName(full)!;
        Directory.CreateDirectory(dir);
        if (HasReparseAncestor(full))
            throw new IOException(
                "The destination path passes through a link.");
        string tmp = Path.Combine(dir,
            "." + Path.GetFileName(full) + "."
            + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var input = new FileStream(source,
                       FileMode.Open, FileAccess.Read,
                       FileShare.Read))
            using (var output = new FileStream(tmp,
                       FileMode.CreateNew, FileAccess.Write,
                       FileShare.Delete))
            {
                RestrictTempAcl(tmp);
                var chunk = new byte[81920];
                long total = 0;
                int read;
                while ((read = input.Read(
                           chunk, 0, chunk.Length)) > 0)
                {
                    total += read;
                    if (total > maxBytes)
                        throw new InvalidDataException(
                            "File exceeds the size limit.");
                    output.Write(chunk, 0, read);
                }
                output.Flush(flushToDisk: true);
            }
            CopyTargetAcl(full, tmp);
            string tmpHash = UpdateGate.HashFile(tmp);
            File.Move(tmp, full, overwrite: true);
            if (!string.Equals(UpdateGate.HashFile(full),
                    tmpHash, StringComparison.OrdinalIgnoreCase))
                throw new IOException(
                    "The copied file did not verify "
                    + "after the move.");
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); }
            catch { /* best effort */ }
        }
    }

    /// <summary>Deletes orphaned migration temps
    /// ("name.migrating-&lt;guid&gt;") older than the age
    /// bound in a directory we already trust. Never follows
    /// links; fresh temps may belong to a live migration.</summary>
    public static int CleanupMigratingTemps(string dir) =>
        CleanupMigratingTemps(dir, TimeSpan.FromMinutes(10));

    /// <summary>Only our exact migration temps are touched:
    /// a known data file name plus ".migrating-" plus a
    /// 32-hex GUID, old enough, not a link, and provably
    /// unheld (exclusive-open probe) before deletion. A
    /// user file that merely contains ".migrating-" stays.</summary>
    public static int CleanupMigratingTemps(
        string dir, TimeSpan minAge)
    {
        string[] bases =
        {
            "data.bin", "data.bin.bak", "data.bin.anchor",
            "app-state.dpapi", "ai-key.dpapi",
        };
        int removed = 0;
        try
        {
            var info = new DirectoryInfo(dir);
            if (!info.Exists
                || (info.Attributes
                    & FileAttributes.ReparsePoint) != 0)
                return 0;
            foreach (string entry in
                     Directory.GetFiles(dir, "*.migrating-*"))
            {
                try
                {
                    string name = Path.GetFileName(entry);
                    int marker = name.LastIndexOf(
                        ".migrating-", StringComparison.Ordinal);
                    if (marker < 0) continue;
                    string baseName = name[..marker];
                    string suffix = name[(marker + 11)..];
                    if (!bases.Contains(baseName)
                        || suffix.Length != 32
                        || !suffix.All(c =>
                            c is >= '0' and <= '9'
                                or >= 'a' and <= 'f'
                                or >= 'A' and <= 'F'))
                        continue;
                    var file = new FileInfo(entry);
                    if ((file.Attributes
                            & FileAttributes.ReparsePoint) != 0)
                        continue;
                    if (DateTime.UtcNow - file.LastWriteTimeUtc
                        < minAge)
                        continue;
                    try
                    {
                        using var probe = new FileStream(entry,
                            FileMode.Open, FileAccess.ReadWrite,
                            FileShare.None);
                    }
                    catch (IOException) { continue; }
                    catch (UnauthorizedAccessException)
                    { continue; }
                    File.Delete(entry);
                    removed++;
                }
                catch { /* best effort */ }
            }
        }
        catch { /* best effort */ }
        return removed;
    }

    public static void WriteAllText(string path, string text) =>
        WriteAllBytes(path, Encoding.UTF8.GetBytes(text));

    /// <summary>Deletes orphaned temp files from crashed atomic writes
    /// of <paramref name="targetPath"/> (".name.&lt;guid&gt;.tmp" beside
    /// it). Only our exact pattern is touched, and only once it is old
    /// enough that no live write can still own it — a fresh temp may
    /// belong to a write in flight in this or another process.</summary>
    public static int CleanupOrphanTemps(string targetPath) =>
        CleanupOrphanTemps(targetPath, TimeSpan.FromMinutes(10));

    public static int CleanupOrphanTemps(string targetPath, TimeSpan minAge)
    {
        try
        {
            string full = Path.GetFullPath(targetPath);
            string dir = Path.GetDirectoryName(full)!;
            if (!Directory.Exists(dir)) return 0;
            string prefix = "." + Path.GetFileName(full) + ".";
            int removed = 0;
            foreach (var file in Directory.GetFiles(dir, prefix + "*.tmp"))
            {
                string name = Path.GetFileName(file);
                string middle = name[prefix.Length..^4];
                if (middle.Length != 32
                    || !middle.All(c => c is >= '0' and <= '9'
                        or >= 'a' and <= 'f' or >= 'A' and <= 'F'))
                    continue;
                try
                {
                    var age = DateTime.UtcNow
                        - File.GetLastWriteTimeUtc(file);
                    // Only a genuinely old temp is an orphan. A
                    // future mtime (clock moved back) or a temp
                    // aged by sleep while its writer was suspended
                    // may still be live: the exclusive-open check
                    // below is what proves no writer holds it.
                    if (age < minAge) continue;
                    try
                    {
                        using var probe = new FileStream(file,
                            FileMode.Open, FileAccess.ReadWrite,
                            FileShare.None);
                    }
                    catch (IOException) { continue; }
                    catch (UnauthorizedAccessException) { continue; }
                    File.Delete(file);
                    removed++;
                }
                catch { /* best effort */ }
            }
            return removed;
        }
        catch { return 0; }
    }

    /// <summary>Reads a file under a hard size cap, checked from the file
    /// length before the content is read into memory.</summary>
    public static byte[] ReadAllBytesCapped(string path, long maxBytes)
    {
        var info = new FileInfo(path);
        if (info.Length > maxBytes)
            throw new InvalidDataException("File exceeds the size limit.");
        using var stream = new FileStream(path, FileMode.Open,
            FileAccess.Read, FileShare.Read);
        // One exact allocation sized from the file, read
        // into it directly: no MemoryStream growth plus a
        // second full copy on the way out. A file that
        // grows past its stated length (or the cap) while
        // reading is refused, never truncated silently.
        long stated = info.Length;
        var buffer = new byte[stated];
        int filled = 0;
        while (filled < buffer.Length)
        {
            int read = stream.Read(buffer, filled,
                buffer.Length - filled);
            if (read == 0) break;
            filled += read;
        }
        if (filled < buffer.Length)
            Array.Resize(ref buffer, filled);
        if (stream.ReadByte() >= 0)
            throw new InvalidDataException(
                "File exceeds the size limit.");
        return buffer;
    }

    /// <summary>Atomically copies <paramref name="source"/> over
    /// <paramref name="destination"/> (used for the .bak copy).</summary>
    public static void Copy(string source, string destination) =>
        CopyCapped(source, destination, 160L * 1024 * 1024);
}

/// <summary>Quarantine age order, shared by the document
/// store and the app-state quarantine: the dated stamp
/// in the name first, then the numeric same-second
/// suffix (absent is the first of that second). Plain
/// lexicographic order puts -9 after -10 and would
/// prune a newer copy while an older one stands; a
/// name with no readable stamp is the oldest.</summary>
/// <summary>Replace-all journal decision: an import or
/// fresh start writes cleared device state and the new
/// document as two files, so a kill between them must
/// never leave the old expired-code/cooldown state over
/// the new document, nor cleared state over the old
/// document after a rollback. The journal (written
/// before either file moves) records both states and
/// both document fingerprints; on load the document
/// actually on disk decides which state stands.</summary>
public static class ReplaceJournal
{
    public enum Decision
    {
        /// <summary>Old document stands: old state stands.</summary>
        WriteOldState,
        /// <summary>New document stands and old secrets are
        /// still on disk: cleared state must land.</summary>
        WriteClearedState,
        /// <summary>New document stands and the state on
        /// disk already carries no old secrets (the clear
        /// landed, or state evolved past it): keep it.</summary>
        KeepCurrentState,
        /// <summary>No document stands but quarantined
        /// copies do: restore them and the old state.</summary>
        RestoreQuarantinedAndOldState,
        /// <summary>Document advanced past both
        /// fingerprints while old secrets still stand:
        /// strip only the secrets, keep the rest.</summary>
        StripSecretsFromCurrentState,
        /// <summary>Nothing identifiable stands and no
        /// quarantine to restore: cleared state is the
        /// safe side.</summary>
        WriteClearedStateNoDocument,
    }

    public static Decision Decide(
        bool documentPresent,
        bool matchesOld, bool matchesNew,
        bool stateHasOldSecrets, bool hasQuarantined)
    {
        if (!documentPresent)
            return hasQuarantined
                ? Decision.RestoreQuarantinedAndOldState
                : Decision.WriteClearedStateNoDocument;
        if (matchesNew)
            return stateHasOldSecrets
                ? Decision.WriteClearedState
                : Decision.KeepCurrentState;
        if (matchesOld)
            return Decision.WriteOldState;
        return stateHasOldSecrets
            ? Decision.StripSecretsFromCurrentState
            : Decision.KeepCurrentState;
    }

    /// <summary>Document fingerprint: event count plus
    /// tail hash. The import/fresh-start log line is
    /// appended before the journal is written, so the
    /// new fingerprint is the one that lands.</summary>
    public static (int Events, string Hash) Fingerprint(
        DataDocument doc) =>
        (doc.Events.Count,
         doc.Events.Count > 0
             ? doc.Events[^1].Hash
             : IntegrityLog.GenesisHash);

    public static bool Matches(
        DataDocument doc, int events, string hash)
    {
        var (count, tail) = Fingerprint(doc);
        return count == events
            && string.Equals(tail, hash,
                StringComparison.Ordinal);
    }
}

public static class QuarantineOrder
{
    public static (string Stamp, long Suffix) Key(
        string fileName)
    {
        int at = fileName.IndexOf(".corrupt-",
            StringComparison.Ordinal);
        if (at < 0) return ("", 0);
        string rest = fileName[(at + ".corrupt-".Length)..];
        // yyyyMMdd-HHmmss, then an optional -N suffix.
        if (rest.Length < 15
            || !rest[..8].All(char.IsAsciiDigit)
            || rest[8] != '-'
            || !rest[9..15].All(char.IsAsciiDigit))
            return ("", 0);
        string stamp = rest[..15];
        if (rest.Length == 15) return (stamp, 0);
        if (rest[15] == '-'
            && rest[16..].Length > 0
            && rest[16..].All(char.IsAsciiDigit)
            && long.TryParse(rest[16..],
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo
                    .InvariantCulture, out long suffix))
            return (stamp, suffix);
        return (stamp, 0);
    }

    /// <summary>Newest first, name as the deterministic
    /// tie-break across the main/backup/anchor copies
    /// quarantined in the same second.</summary>
    public static IOrderedEnumerable<string> NewestFirst(
        IEnumerable<string> files) =>
        files.OrderByDescending(f =>
                Key(Path.GetFileName(f)).Stamp,
            StringComparer.Ordinal)
            .ThenByDescending(f =>
                Key(Path.GetFileName(f)).Suffix)
            .ThenByDescending(f => f,
                StringComparer.Ordinal);

    /// <summary>The stamp in the name as a UTC instant, or
    /// null when the name carries no readable stamp.</summary>
    public static DateTime? StampUtc(string fileName)
    {
        string stamp = Key(fileName).Stamp;
        if (stamp.Length != 15) return null;
        return DateTime.TryParseExact(stamp, "yyyyMMdd-HHmmss",
            System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal
                | System.Globalization.DateTimeStyles
                    .AdjustToUniversal, out var at)
            ? at : null;
    }

    /// <summary>Files to delete so at most <paramref
    /// name="cap"/> quarantine copies stand, without ever
    /// deleting the actual newest evidence. A future stamp
    /// (planted, or written before a clock rollback) is
    /// capped at now, so it cannot outrank every real copy
    /// forever; the newest by write time and the newest by
    /// capped stamp/suffix are both protected and occupy
    /// cap slots, and the excess prunes oldest-first by
    /// capped stamp, suffix, then write time. A name with
    /// no readable stamp ages by its write time.</summary>
    public static List<string> PruneCandidates(
        IReadOnlyList<string> files, int cap, DateTime nowUtc,
        Func<string, DateTime> writeTimeUtc)
    {
        if (files.Count <= Math.Max(0, cap))
            return new List<string>();
        DateTime Effective(string f)
        {
            DateTime at = StampUtc(Path.GetFileName(f))
                ?? writeTimeUtc(f);
            return at > nowUtc ? nowUtc : at;
        }
        var ranked = files
            .OrderByDescending(Effective)
            .ThenByDescending(f =>
                Key(Path.GetFileName(f)).Suffix)
            .ThenByDescending(writeTimeUtc)
            .ThenByDescending(f => f, StringComparer.Ordinal)
            .ToList();
        var protectedSet = new HashSet<string>(
            StringComparer.Ordinal)
        {
            ranked[0],
            files.OrderByDescending(writeTimeUtc)
                .ThenByDescending(Effective)
                .ThenByDescending(f =>
                    Key(Path.GetFileName(f)).Suffix)
                .ThenByDescending(f => f,
                    StringComparer.Ordinal)
                .First(),
        };
        var keep = new HashSet<string>(
            StringComparer.Ordinal);
        foreach (string f in ranked)
        {
            if (keep.Count >= Math.Max(cap, protectedSet.Count))
                break;
            if (protectedSet.Contains(f)
                || keep.Count < cap - protectedSet.Count
                    + protectedSet.Count(p => keep.Contains(p)))
                keep.Add(f);
        }
        // Protected copies keep even when the ranking above
        // filled the cap before reaching them.
        foreach (string f in protectedSet) keep.Add(f);
        return ranked.Where(f => !keep.Contains(f)).ToList();
    }
}

/// <summary>The encrypted data document at rest: a random AES-256 key encrypts
/// the JSON document; the key itself is stored wrapped by the OS secret store
/// (DPAPI on Windows). Atomic writes with one backup copy; a corrupt main
/// file falls back to the backup and says so. If both copies are corrupt
/// they are quarantined untouched and the caller opens read-only with an
/// explicit choice — nothing is overwritten until the user decides.
///
/// Integrity anchor (SPEC canonical): the last event hash and the event
/// count are also kept in a separate secret-store-wrapped record, updated
/// on every save and verified on open, so truncating the log tail or
/// rolling the data file back to an older copy is detected unless the
/// anchor is rolled back too.</summary>
public sealed class EncryptedDocumentStore
{
    public const string Format = "djnproctor-data";
    private readonly string _path;
    private readonly IKeyWrapper _wrapper;
    private readonly object _writeLock = new();
    // SHA-256 of the main file as this process last wrote or verified
    // it. Rotating the .bak needs the current main to be known-good;
    // re-decrypting and re-validating the whole document on every save
    // (every 10 seconds during a session) is the heavy path this avoids.
    private string? _knownGoodMainHash;
    // Hash of the document JSON as last saved/loaded here: an
    // unchanged document is not rewritten and its .bak not recopied.
    private string? _lastDocumentHash;
    /// <summary>The main file changed under this process (a
    /// rollback or external edit was detected at save time and
    /// the .bak was not rotated over it).</summary>
    public bool ExternalMainChangeDetected { get; private set; }
    // Counted, deduplicated detections for the app to surface
    // as an event/alert: detection was silent before. Each
    // distinct external state counts once, however many
    // saves run into it.
    public int ExternalMainChangeCount { get; private set; }
    public int AnchorChangeCount { get; private set; }
    private string? _lastExternalMainSignature;
    private string? _knownAnchorSignature;
    private string? _lastAnchorChangeSignature;

    private static string FileSignature(string path)
    {
        try
        {
            if (!File.Exists(path)) return "<missing>";
            return Convert.ToHexString(SHA256.HashData(
                AtomicFile.ReadAllBytesCapped(path, 1024 * 1024)))
                .ToLowerInvariant();
        }
        catch { return "<unreadable>"; }
    }

    private void RememberAnchor()
    {
        lock (_writeLock)
            _knownAnchorSignature = FileSignature(AnchorPath);
    }

    /// <summary>At save entry: an anchor deleted or replaced
    /// under this process, or a main file deleted under it,
    /// counts once per distinct external state. The save
    /// then proceeds (in-memory document wins) but never
    /// silently.</summary>
    private void DetectExternalChangesLocked()
    {
        if (_knownAnchorSignature is not null)
        {
            string current = FileSignature(AnchorPath);
            if (current != _knownAnchorSignature
                && current != _lastAnchorChangeSignature)
            {
                _lastAnchorChangeSignature = current;
                AnchorChangeCount++;
            }
            _knownAnchorSignature = current;
        }
        if (_knownGoodMainHash is not null
            && !File.Exists(_path)
            && _lastExternalMainSignature != "<missing>")
        {
            _lastExternalMainSignature = "<missing>";
            ExternalMainChangeDetected = true;
            ExternalMainChangeCount++;
        }
    }

    public EncryptedDocumentStore(string path, IKeyWrapper wrapper)
    {
        _path = path;
        _wrapper = wrapper;
    }

    public string BackupPath => _path + ".bak";
    public string AnchorPath => _path + ".anchor";

    public enum LoadStatus { Loaded, RecoveredFromBackup, BothCorrupt, NotFound, FutureVersion }
    public enum AnchorStatus { Ok, Missing, Mismatch, Corrupt, Unsupported }

    public sealed record LoadResult(
        DataDocument? Document, LoadStatus Status, AnchorStatus Anchor,
        long AnchorEventCount, long DocumentEventCount,
        string? QuarantinedMain = null,
        long? AnchorAckAt = null, long? AnchorAckAnchorCount = null,
        string? AnchorAckAnchorHash = null,
        long? AnchorAckDocumentCount = null,
        string? AnchorAckDocumentHash = null,
        string? AnchorHash = null, long DocumentBytes = 0,
        string? CorruptMainHash = null)
    {
        public bool RecoveredFromBackup => Status == LoadStatus.RecoveredFromBackup;
    }

    private void CleanupOrphans()
    {
        AtomicFile.CleanupOrphanTemps(_path);
        AtomicFile.CleanupOrphanTemps(BackupPath);
        AtomicFile.CleanupOrphanTemps(AnchorPath);
    }

    public void Save(DataDocument document, bool commitAnchor = true) =>
        SaveSerialized(DocumentJson.Serialize(document),
            document.Events.Count,
            document.Events.Count > 0
                ? document.Events[^1].Hash : IntegrityLog.GenesisHash,
            commitAnchor);

    /// <summary>Saves an already-serialised document snapshot. The app
    /// snapshots on the UI thread and calls this on a background thread
    /// for periodic saves, so encryption and file I/O never freeze the
    /// session screen. All writes serialise on one lock; the caller
    /// owns ordering (a generation counter) so an older snapshot can
    /// never land after a newer one.</summary>
    /// <param name="commitAnchor">False for the anchor-
    /// acknowledgement save: the document lands first with a
    /// pending-ack anchor, and the acknowledgement commits
    /// only afterwards, so a failed save or crash never leaves
    /// an effective acknowledgement behind.</param>
    public void SaveSerialized(string documentJson, int eventCount,
        string lastHash, bool commitAnchor = true)
    {
        // Byte guard before anything is written: an oversized
        // document is refused cleanly, never half-written and
        // never an out-of-memory crash mid-save.
        // One encode serves the size guard, the hash, and
        // the plaintext: a 40 MB document is not re-encoded
        // per question.
        byte[] plain = Encoding.UTF8.GetBytes(documentJson);
        if (plain.Length > DocumentBounds.MaxDocumentJsonBytes)
        {
            CryptographicOperations.ZeroMemory(plain);
            throw new InvalidDataException(
                "Document exceeds the local size limit; nothing was saved.");
        }
        lock (_writeLock)
        {
          try
          {
            DetectExternalChangesLocked();
            CleanupOrphans();
            string documentHash = Convert.ToHexString(SHA256.HashData(
                plain)).ToLowerInvariant();
            if (documentHash == _lastDocumentHash
                && File.Exists(_path) && File.Exists(AnchorPath)
                && MainVerifies())
            {
                // Unchanged document: no rewrite, no .bak copy — but
                // a pending anchor left by a crash mid-save is
                // finalised now. Leaving it pending would let a
                // later rollback to the committed state pass
                // verification as "the save never landed".
                var (anchorStatus, anchorCount, anchorHash,
                    pendingCount, pendingHash, _,
                    existingPendingAck) = ReadAnchorFull();
                bool exact = anchorStatus == AnchorStatus.Ok
                    && pendingCount is null
                    && anchorCount == eventCount
                    && anchorHash == lastHash;
                if (!exact || !commitAnchor)
                {
                    if (existingPendingAck
                        && anchorStatus == AnchorStatus.Ok)
                        // An ordinary save never silently
                        // commits a pending acknowledgement:
                        // the gate stands until
                        // RecordAnchorAcknowledgement.
                        WriteAnchor(anchorCount,
                            anchorHash ?? IntegrityLog.GenesisHash,
                            eventCount, lastHash, pendingAck: true);
                    else if (commitAnchor)
                        WriteAnchor(eventCount, lastHash);
                    else if (anchorStatus == AnchorStatus.Ok)
                        // Pending-ack: committed state preserved,
                        // gate stays until the ack commits.
                        WriteAnchor(anchorCount,
                            anchorHash ?? IntegrityLog.GenesisHash,
                            eventCount, lastHash, pendingAck: true);
                    else
                        WriteAnchor(0, IntegrityLog.GenesisHash,
                            eventCount, lastHash, pendingAck: true);
                }
                return;
            }
            // One-save-step anchor: the pending state is recorded
            // before the main file moves, the committed state after.
            // A crash between them is recognisable exactly; a document
            // ahead of the anchor by more than this one save is not.
            var (prevStatus, prevCount, prevHash) = ReadAnchor();
            // Two interruptions in a row must not manufacture
            // a mismatch: if the pending save actually landed
            // (main matches pending exactly), pending is the
            // committed state this save builds on — building
            // on the older committed state would leave a
            // crash-before-main looking like a rollback.
            var (_, _, _, pendCount, pendHash, _, pendAck) =
                ReadAnchorFull();
            if (prevStatus == AnchorStatus.Ok
                && pendCount is not null && !pendAck)
            {
                var (effCount, effHash) = EffectiveAnchorBase(
                    prevCount, prevHash, pendCount, pendHash,
                    MainEventTail());
                prevCount = effCount; prevHash = effHash;
            }
            bool preservePendingAck = pendAck
                && prevStatus == AnchorStatus.Ok;
            if (commitAnchor && !preservePendingAck)
                // No previous anchor (first save): the committed
                // state is genesis, so a failed first save leaves
                // a pending-only anchor that load treats as no
                // data yet — never an anchor-gate mismatch.
                WriteAnchor(
                    prevStatus == AnchorStatus.Ok ? prevCount : 0,
                    prevStatus == AnchorStatus.Ok && prevHash is not null
                        ? prevHash : IntegrityLog.GenesisHash,
                    eventCount, lastHash);
            else
                WriteAnchor(
                    prevStatus == AnchorStatus.Ok ? prevCount : 0,
                    prevStatus == AnchorStatus.Ok && prevHash is not null
                        ? prevHash : IntegrityLog.GenesisHash,
                    eventCount, lastHash, pendingAck: true);
            byte[] key = RandomNumberGenerator.GetBytes(AesGcmBox.KeyBytes);
            byte[] nonce = RandomNumberGenerator.GetBytes(AesGcmBox.NonceBytes);
            var envelope = new JsonObject
            {
                ["format"] = Format,
                ["version"] = 1,
                ["wrappedKey"] = Convert.ToBase64String(_wrapper.Wrap(key)),
                ["nonce"] = Convert.ToBase64String(nonce),
                ["ciphertext"] = Convert.ToBase64String(
                    AesGcmBox.Encrypt(key, nonce, plain, Encoding.UTF8.GetBytes(Format))),
            };
            CryptographicOperations.ZeroMemory(key);

            // Backup copy first (atomically), then the new main file,
            // then the anchor. A crash between main and anchor leaves
            // the anchor one save behind with a matching prefix, which
            // verification accepts; a rolled-back or truncated document
            // is behind the anchor and fails. The .bak rotates only when
            // the current main file is known-good: a corrupt main must
            // never overwrite the last good backup.
            if (File.Exists(_path) && MainVerifies(out byte[]? mainBytes)
                && mainBytes is not null
                && !BackupAlreadyCurrent())
                AtomicFile.WriteNoFollow(BackupPath, mainBytes);
            byte[] envelopeBytes = Encoding.UTF8.GetBytes(envelope.ToJsonString());
            AtomicFile.WriteNoFollow(_path, envelopeBytes);
            _knownGoodMainHash = Convert.ToHexString(
                SHA256.HashData(envelopeBytes)).ToLowerInvariant();
            _lastDocumentHash = documentHash;
            if (commitAnchor && !preservePendingAck)
                WriteAnchor(eventCount, lastHash);
            // commitAnchor false, or a pending acknowledgement
            // an ordinary save must not silently commit: the
            // pending-ack anchor stands until
            // RecordAnchorAcknowledgement commits it.
          }
          finally
          {
            CryptographicOperations.ZeroMemory(plain);
          }
        }
    }

    /// <summary>The .bak already holds exactly the current main
    /// file: copying it again would only wear the disk. The main
    /// hash is already known, so only the .bak is read.</summary>
    private bool BackupAlreadyCurrent()
    {
        try
        {
            if (!File.Exists(BackupPath)
                || _knownGoodMainHash is null) return false;
            // Streaming hash: the backup is never read whole
            // into memory just to learn it is current.
            return HashFileCapped(BackupPath)
                == _knownGoodMainHash;
        }
        catch { return false; }
    }

    private bool MainVerifies() =>
        MainVerifies(out _, needBytes: false);

    /// <summary>Verifies the main file and hands back the exact
    /// bytes read, so the .bak rotation copies what was verified
    /// instead of re-reading (and re-hashing) the file.</summary>
    private bool MainVerifies(out byte[]? mainBytes,
        bool needBytes = true)
    {
        mainBytes = null;
        try
        {
            if (_knownGoodMainHash is not null)
            {
                // Streaming hash first: every save verifies
                // the main file, and a ceiling-sized file is
                // never held whole in memory for that. The
                // bytes are read only when the .bak rotation
                // will copy them, and re-hashed as read so a
                // swap between hash and read is never copied
                // on the stale proof.
                string? hash = HashFileCapped(_path);
                if (hash is not null
                    && hash == _knownGoodMainHash)
                {
                    if (!needBytes) return true;
                    byte[] current = AtomicFile
                        .ReadAllBytesCapped(_path,
                            MaxDataFileBytes);
                    if (Convert.ToHexString(
                            SHA256.HashData(current))
                        .ToLowerInvariant()
                        == _knownGoodMainHash)
                    {
                        mainBytes = current;
                        return true;
                    }
                    hash = Convert.ToHexString(
                        SHA256.HashData(current))
                        .ToLowerInvariant();
                }
                hash ??= "<unreadable>";
                // The file changed under this process: a rollback
                // or external edit. It is never trusted as the
                // backup source and never copied over the .bak;
                // the in-memory document rewrites it instead.
                ExternalMainChangeDetected = true;
                if (_lastExternalMainSignature != hash)
                {
                    _lastExternalMainSignature = hash;
                    ExternalMainChangeCount++;
                }
                return false;
            }
            var loaded = LoadFileWithBytes(_path);
            _knownGoodMainHash = loaded.FileHash;
            mainBytes = loaded.FileBytes;
            return true;
        }
        catch { return false; }
    }

    /// <summary>A documented anchor acknowledgement: when the user
    /// acknowledged a mismatch, and the exact anchor/document states
    /// they acknowledged. It lives inside the wrapped anchor record
    /// and survives every later anchor rewrite, so acknowledging at
    /// the event ceiling — where no log line can be appended —
    /// still leaves a durable record that is never erased.</summary>
    public sealed record AnchorAck(
        long At, long AnchorCount, string AnchorHash,
        long DocumentCount, string DocumentHash);

    private AnchorAck? _anchorAck;

    private void WriteAnchor(long eventCount, string lastHash,
        long? pendingCount = null, string? pendingHash = null,
        bool pendingAck = false)
    {
        // Preserve a documented acknowledgement across rewrites.
        if (_anchorAck is null)
            _anchorAck = ReadAnchorFull().Ack;
        var anchor = new JsonObject
        {
            ["eventCount"] = eventCount,
            ["lastHash"] = lastHash,
        };
        if (pendingCount is not null && pendingHash is not null)
        {
            anchor["pendingCount"] = pendingCount.Value;
            anchor["pendingHash"] = pendingHash;
            if (pendingAck) anchor["pendingAck"] = true;
        }
        if (_anchorAck is not null)
        {
            anchor["ackAt"] = _anchorAck.At;
            anchor["ackAnchorCount"] = _anchorAck.AnchorCount;
            anchor["ackAnchorHash"] = _anchorAck.AnchorHash;
            anchor["ackDocumentCount"] = _anchorAck.DocumentCount;
            anchor["ackDocumentHash"] = _anchorAck.DocumentHash;
        }
        byte[] anchorPlain = Encoding.UTF8.GetBytes(
            anchor.ToJsonString());
        byte[] wrapped;
        try { wrapped = _wrapper.Wrap(anchorPlain); }
        finally
        {
            System.Security.Cryptography
                .CryptographicOperations
                .ZeroMemory(anchorPlain);
        }
        AtomicFile.WriteNoFollow(AnchorPath, wrapped);
        _knownAnchorSignature = Convert.ToHexString(
            SHA256.HashData(wrapped)).ToLowerInvariant();
    }

    /// <summary>Records the user's acknowledgement of an anchor
    /// mismatch and commits the document's current log tail as the
    /// anchor, with the acknowledgement documented inside the
    /// anchor record itself. Works at the event ceiling, where the
    /// log cannot take an acknowledgement line.</summary>
    public void RecordAnchorAcknowledgement(
        long documentCount, string documentHash,
        long anchorCount, string anchorHash, long atMs)
    {
        lock (_writeLock)
        {
            var (_, _, _, pendCount, pendHash, _, pendAck) =
                ReadAnchorFull();
            if (pendAck && (pendCount != documentCount
                    || !string.Equals(pendHash, documentHash,
                        StringComparison.Ordinal)))
                throw new InvalidOperationException(
                    "Anchor acknowledgement does not match "
                    + "the pending acknowledgement save.");
            _anchorAck = new AnchorAck(atMs, anchorCount, anchorHash,
                documentCount, documentHash);
            WriteAnchor(documentCount, documentHash);
        }
    }

    /// <summary>The documented acknowledgement, if one stands.</summary>
    public AnchorAck? ReadAnchorAck() => ReadAnchorFull().Ack;

    private (AnchorStatus Status, long Count, string? Hash,
        long? PendingCount, string? PendingHash, AnchorAck? Ack,
        bool PendingAck)
        ReadAnchorFull()
    {
        if (!File.Exists(AnchorPath))
            return (AnchorStatus.Missing, 0, null, null, null, null, false);
        try
        {
            byte[] plain = _wrapper.Unwrap(AtomicFile.ReadAllBytesCapped(AnchorPath, 1024 * 1024));
            using var doc = JsonDocument.Parse(plain);
            var root = doc.RootElement;
            static bool Hex64(string? v) => v is { Length: 64 }
                && v.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
            var knownFields = new HashSet<string>
            {
                "eventCount", "lastHash", "pendingCount",
                "pendingHash", "pendingAck", "ackAt",
                "ackAnchorCount", "ackAnchorHash",
                "ackDocumentCount", "ackDocumentHash",
            };
            if (root.ValueKind == JsonValueKind.Object
                && root.EnumerateObject()
                    .Any(prop => !knownFields.Contains(prop.Name)))
                // A future anchor field: unsupported, distinctly
                // from corrupt, and never silently ignored.
                return (AnchorStatus.Unsupported, 0, null, null, null,
                    null, false);
            if (root.ValueKind != JsonValueKind.Object
                || AiGuard.HasDuplicateKeys(root)
                || !root.TryGetProperty("eventCount", out var count)
                || count.ValueKind != JsonValueKind.Number
                || !count.TryGetInt64(out long n) || n < 0
                || n > 10_000_000
                || !root.TryGetProperty("lastHash", out var hash)
                || hash.ValueKind != JsonValueKind.String
                || !Hex64(hash.GetString()))
                return (AnchorStatus.Corrupt, 0, null, null, null, null, false);
            long? pendingCount = null;
            string? pendingHash = null;
            bool hasPendingCount = root.TryGetProperty("pendingCount", out var pc);
            bool hasPendingHash = root.TryGetProperty("pendingHash", out var ph);
            if (hasPendingCount != hasPendingHash)
                return (AnchorStatus.Corrupt, 0, null, null, null, null, false);
            if (hasPendingCount)
            {
                if (pc.ValueKind != JsonValueKind.Number
                    || !pc.TryGetInt64(out long pn) || pn < 0
                    || pn > 10_000_000
                    || ph.ValueKind != JsonValueKind.String
                    || !Hex64(ph.GetString()))
                    return (AnchorStatus.Corrupt, 0, null, null, null, null, false);
                pendingCount = pn;
                pendingHash = ph.GetString();
            }
            AnchorAck? ack = null;
            int ackFields = new[]
            {
                "ackAt", "ackAnchorCount", "ackAnchorHash",
                "ackDocumentCount", "ackDocumentHash",
            }.Count(f => root.TryGetProperty(f, out _));
            if (ackFields is > 0 and < 5)
                return (AnchorStatus.Corrupt, 0, null, null, null,
                    null, false);
            if (root.TryGetProperty("pendingAck", out var paCheck)
                && paCheck.ValueKind is not (JsonValueKind.True
                    or JsonValueKind.False))
                return (AnchorStatus.Corrupt, 0, null, null, null,
                    null, false);
            if (root.TryGetProperty("pendingAck", out var paTrue)
                && paTrue.ValueKind == JsonValueKind.True
                && pendingCount is null)
                return (AnchorStatus.Corrupt, 0, null, null, null,
                    null, false);
            if (root.TryGetProperty("ackAt", out var ackAt)
                && ackAt.ValueKind == JsonValueKind.Number
                && ackAt.TryGetInt64(out long ackAtMs) && ackAtMs >= 0
                && ackAtMs <= DocumentBounds.MaxTimestampMs
                && root.TryGetProperty("ackAnchorCount", out var ackAc)
                && ackAc.ValueKind == JsonValueKind.Number
                && ackAc.TryGetInt64(out long ackAnchorCount)
                && ackAnchorCount is >= 0 and <= 10_000_000
                && root.TryGetProperty("ackAnchorHash", out var ackAh)
                && ackAh.ValueKind == JsonValueKind.String
                && Hex64(ackAh.GetString())
                && root.TryGetProperty("ackDocumentCount", out var ackDc)
                && ackDc.ValueKind == JsonValueKind.Number
                && ackDc.TryGetInt64(out long ackDocumentCount)
                && ackDocumentCount is >= 0 and <= 10_000_000
                && root.TryGetProperty("ackDocumentHash", out var ackDh)
                && ackDh.ValueKind == JsonValueKind.String
                && Hex64(ackDh.GetString()))
                ack = new AnchorAck(ackAtMs, ackAnchorCount,
                    ackAh.GetString()!, ackDocumentCount,
                    ackDh.GetString()!);
            // An acknowledgement record with invalid values is
            // corrupt, never silently dropped into acceptance.
            if (ackFields == 5 && ack is null)
                return (AnchorStatus.Corrupt, 0, null, null, null,
                    null, false);
            bool pendingAck = root.TryGetProperty("pendingAck", out var pa)
                && pa.ValueKind == JsonValueKind.True;
            return (AnchorStatus.Ok, n, hash.GetString(),
                pendingCount, pendingHash, ack, pendingAck);
        }
        catch { return (AnchorStatus.Corrupt, 0, null, null, null, null, false); }
    }

    private (AnchorStatus Status, long Count, string? Hash) ReadAnchor()
    {
        var (status, count, hash, _, _, _, _) = ReadAnchorFull();
        return (status, count, hash);
    }

    /// <summary>The committed base a new save builds on when a
    /// pending state stands: pending itself when the main
    /// file's tail matches it exactly (that save landed),
    /// otherwise the committed state. Pure, so the two-
    /// interruption rule is testable without a crash.</summary>
    public static (long Count, string? Hash) EffectiveAnchorBase(
        long committedCount, string? committedHash,
        long? pendingCount, string? pendingHash,
        (long Count, string? Hash)? mainTail) =>
        pendingCount is not null && mainTail is { } tail
            && tail.Count == pendingCount.Value
            && string.Equals(tail.Hash, pendingHash,
                StringComparison.Ordinal)
            ? (pendingCount.Value, pendingHash)
            : (committedCount, committedHash);

    /// <summary>Event tail of the main file as it stands, or
    /// null when it cannot be read. Only consulted while a
    /// pending anchor stands (rare), never per save.</summary>
    private (long Count, string? Hash)? MainEventTail()
    {
        try
        {
            var doc = LoadFile(_path);
            return (doc.Events.Count,
                doc.Events.Count > 0 ? doc.Events[^1].Hash
                    : IntegrityLog.GenesisHash);
        }
        catch { return null; }
    }

    /// <summary>A pending state matching the loaded document
    /// exactly is finalised into the committed anchor at
    /// load, so the next interruption starts from a clean
    /// committed state instead of stacking pendings. A
    /// pending acknowledgement is never finalised here: its
    /// gate stands until the acknowledgement commits.</summary>
    public bool FinalizePendingAnchor(DataDocument document)
    {
        lock (_writeLock)
        {
            var (status, _, _, pendingCount, pendingHash, _,
                pendingAck) = ReadAnchorFull();
            if (status != AnchorStatus.Ok || pendingAck
                || pendingCount is null
                || document.Events.Count != pendingCount.Value)
                return false;
            string tail = document.Events.Count > 0
                ? document.Events[^1].Hash
                : IntegrityLog.GenesisHash;
            if (!string.Equals(tail, pendingHash,
                    StringComparison.Ordinal))
                return false;
            WriteAnchor(pendingCount.Value, pendingHash!);
            return true;
        }
    }

    /// <summary>Compares the document's log against the anchor. Fewer events
    /// than the anchor, or a different hash at the anchor position, means
    /// truncation or rollback. More events with a matching prefix is the
    /// crash window between data write and anchor write.</summary>
    public AnchorStatus VerifyAnchor(DataDocument document, out long anchorCount)
    {
        var (status, count, hash, pendingCount, pendingHash, _,
            pendingAck) = ReadAnchorFull();
        anchorCount = count;
        if (status != AnchorStatus.Ok) return status;
        string HashAt(long n) => n == 0
            ? IntegrityLog.GenesisHash
            : document.Events[(int)n - 1].Hash;
        // An acknowledgement save that landed but whose ack
        // never committed: the gate stays until it does, so a
        // crash or failed ack write leaves no effective ack.
        // This stands even when the document equals the
        // committed state (the event-ceiling ack, where the
        // document itself did not change).
        if (pendingAck) return AnchorStatus.Mismatch;
        // Exact committed state.
        if (document.Events.Count == count
            && string.Equals(HashAt(count), hash, StringComparison.Ordinal))
            return AnchorStatus.Ok;
        // The one in-flight save: main moved, final anchor did
        // not. A document matching pending exactly is that
        // save, accepted and finalised on load — including an
        // import or fresh start, whose log shares no prefix
        // with the committed anchor it replaces. Pending lives
        // inside the wrapped anchor record, so it cannot be
        // forged into a rollback disguise without the key.
        if (pendingCount is not null
            && document.Events.Count == pendingCount.Value
            && string.Equals(HashAt(pendingCount.Value), pendingHash,
                StringComparison.Ordinal))
            return AnchorStatus.Ok;
        // The save never reached the main file: the committed prefix
        // stands exactly as anchored.
        if (pendingCount is not null
            && document.Events.Count == count
            && string.Equals(HashAt(count), hash, StringComparison.Ordinal))
            return AnchorStatus.Ok;
        // A genesis anchor over a non-empty document, a truncated or
        // rolled-back log, and a document ahead by more than the one
        // recorded save step are all mismatches. (A pre-pending-format
        // anchor with a matching prefix is the legacy crash window,
        // accepted once; the next save upgrades the format.)
        if (pendingCount is null && count > 0
            && document.Events.Count > count
            && string.Equals(HashAt(count), hash, StringComparison.Ordinal))
            return AnchorStatus.Ok;
        return AnchorStatus.Mismatch;
    }

    /// <summary>Loads the document. With
    /// <paramref name="allowSideEffects"/> false nothing is
    /// written, moved, quarantined, or cleaned: the caller can
    /// learn whether a gate stands before any side effect, and
    /// run <see cref="RunDeferredLoadSideEffects"/> afterwards
    /// only when no gate stands.</summary>
    public LoadResult Load(bool allowSideEffects = true)
    {
        if (allowSideEffects) CleanupOrphans();
        if (!Exists)
        {
            // Data deleted but the anchor remains: that is a mismatch the
            // user must acknowledge, not a silent fresh start. The
            // one exception is a pending-only genesis anchor left
            // by a failed first save: nothing ever landed, so
            // there is nothing to acknowledge.
            var (anchorStatus, anchorN, anchorH, pendingN, _, ackRec, _) =
                ReadAnchorFull();
            bool pendingOnlyFirstSave = anchorStatus == AnchorStatus.Ok
                && anchorN == 0 && pendingN is not null && ackRec is null;
            RememberAnchor();
            return new LoadResult(null, LoadStatus.NotFound,
                pendingOnlyFirstSave ? AnchorStatus.Missing
                : anchorStatus == AnchorStatus.Ok ? AnchorStatus.Mismatch : anchorStatus,
                anchorN, 0, AnchorHash: anchorH);
        }
        DataDocument? document = null;
        var status = LoadStatus.BothCorrupt;
        string? quarantinedMain = null;
        string? corruptMainHash = null;
        long documentBytes = 0;
        string? loadedPlainHash = null;
        try
        {
            var loaded = LoadFileWithBytes(_path);
            document = loaded.Document;
            documentBytes = loaded.PlainBytes;
            loadedPlainHash = loaded.PlainHash;
            status = LoadStatus.Loaded;
            _knownGoodMainHash = loaded.FileHash;
        }
        catch (FutureSchemaException)
        {
            // Written by a newer version: read-only and distinct.
            // No backup fallback (that would roll newer data back),
            // no quarantine, nothing replaced.
            var (aStatus, aCount, aHash) = ReadAnchor();
            RememberAnchor();
            return new LoadResult(null, LoadStatus.FutureVersion,
                aStatus, aCount, 0, AnchorHash: aHash);
        }
        catch (Exception)
        {
            // Fingerprint the corrupt main exactly as found:
            // a later (deferred) quarantine must move this
            // file, never a healthy replacement swapped in
            // after the check.
            corruptMainHash = HashFileCapped(_path);
            // Any failure reading the main file — corruption, wrong types,
            // a key that no longer unwraps — falls back to the backup.
            try
            {
                var loaded = LoadFileWithBytes(BackupPath);
                document = loaded.Document;
                documentBytes = loaded.PlainBytes;
                loadedPlainHash = loaded.PlainHash;
                status = LoadStatus.RecoveredFromBackup;
                // The corrupt main is quarantined untouched before any
                // later save can overwrite the evidence. Deferred
                // when side effects are not yet allowed.
                if (allowSideEffects && File.Exists(_path)
                    && corruptMainHash is not null
                    && HashFileCapped(_path) == corruptMainHash)
                {
                    string stamp = DateTimeOffset.UtcNow
                        .ToString("yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture);
                    string target = _path + ".corrupt-" + stamp;
                    int suffix = 1;
                    while (File.Exists(target))
                        target = _path + ".corrupt-" + stamp + "-" + suffix++;
                    try
                    {
                        File.Move(_path, target);
                        quarantinedMain = target;
                        PruneQuarantine();
                    }
                    catch { /* recovery still stands; save rotation guards .bak */ }
                }
            }
            catch (FutureSchemaException)
            {
                var (aStatus, aCount, aHash) = ReadAnchor();
                RememberAnchor();
            return new LoadResult(null, LoadStatus.FutureVersion,
                    aStatus, aCount, 0, AnchorHash: aHash);
            }
            catch (Exception)
            {
                document = null;
                status = LoadStatus.BothCorrupt;
            }
        }
        if (document is null)
        {
            // Both corrupt: the anchor state is reported exactly
            // as it stands, never as missing.
            var (aStatus, aCount, aHash) = ReadAnchor();
            RememberAnchor();
            return new LoadResult(null, status, aStatus, aCount, 0,
                AnchorHash: aHash);
        }
        // The plaintext hash from the read itself; if the file
        // was written in a non-canonical spelling the next save
        // simply rewrites once and re-anchors the hash.
        _lastDocumentHash = loadedPlainHash;
        var anchor = VerifyAnchor(document, out long anchorCount);
        if (allowSideEffects && anchor == AnchorStatus.Ok)
            try { FinalizePendingAnchor(document); } catch { }
        var ack = ReadAnchorAck();
        var (_, _, anchorHash, _, _, _, _) = ReadAnchorFull();
        RememberAnchor();
        return new LoadResult(document, status, anchor, anchorCount,
            document.Events.Count, quarantinedMain,
            ack?.At, ack?.AnchorCount, ack?.AnchorHash,
            ack?.DocumentCount, ack?.DocumentHash, anchorHash,
            documentBytes, corruptMainHash);
    }

    /// <summary>The deferred half of a side-effect-free load:
    /// orphan-temp cleanup and quarantining a corrupt main that
    /// the backup replaced. Returns the quarantined main path,
    /// if any. Call only once no gate stands.</summary>
    public string? RunDeferredLoadSideEffects(LoadResult result)
    {
        CleanupOrphans();
        if (result.Document is not null
            && result.Anchor == AnchorStatus.Ok)
            try { FinalizePendingAnchor(result.Document); }
            catch { }
        if (!result.RecoveredFromBackup || !File.Exists(_path))
            return result.QuarantinedMain;
        // Re-verify identity before the move: the main that
        // stands now must be byte-for-byte the corrupt file
        // the load judged. A healthy replacement swapped in
        // since is never quarantined, and without a recorded
        // fingerprint nothing moves at all.
        if (result.CorruptMainHash is null
            || HashFileCapped(_path) != result.CorruptMainHash)
            return result.QuarantinedMain;
        string stamp = DateTimeOffset.UtcNow
            .ToString("yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture);
        string target = _path + ".corrupt-" + stamp;
        int suffix = 1;
        while (File.Exists(target))
            target = _path + ".corrupt-" + stamp + "-" + suffix++;
        try
        {
            File.Move(_path, target);
            PruneQuarantine();
            return target;
        }
        catch { return result.QuarantinedMain; }
    }

    /// <summary>Moves the corrupt copies aside untouched, with a dated name,
    /// so an explicit fresh start or import never overwrites the evidence.</summary>
    /// <summary>The quarantine targets a move at
    /// <paramref name="nowMs"/> would use, computed without
    /// moving anything: the replace journal records them
    /// before any file moves, so a kill during the move is
    /// still decided by the journal. Only copies standing
    /// now are planned.</summary>
    public IReadOnlyList<string> PlanQuarantine(long nowMs)
    {
        string stamp = DateTimeOffset.FromUnixTimeMilliseconds(nowMs)
            .UtcDateTime.ToString("yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture);
        var planned = new List<string>();
        foreach (var path in new[] { _path, BackupPath, AnchorPath })
        {
            if (!File.Exists(path)) continue;
            string target = path + ".corrupt-" + stamp;
            int suffix = 1;
            while (File.Exists(target)
                   || planned.Contains(target))
                target = path + ".corrupt-" + stamp + "-"
                    + suffix++;
            planned.Add(target);
        }
        return planned;
    }

    public IReadOnlyList<string> QuarantineCorrupt(long nowMs) =>
        QuarantineCorrupt(nowMs, planned: null);

    /// <summary>Moves the corrupt copies aside, to the
    /// planned targets when the journal already recorded
    /// them. A planned target taken in the meantime bumps
    /// to the next suffix and the caller re-journals the
    /// actual list before any state or document save.</summary>
    public IReadOnlyList<string> QuarantineCorrupt(
        long nowMs, IReadOnlyList<string>? planned)
    {
        string stamp = DateTimeOffset.FromUnixTimeMilliseconds(nowMs)
            .UtcDateTime.ToString("yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture);
        var moved = new List<string>();
        // The anchor is quarantined with the corrupt copies:
        // leaving it standing after the explicit fresh-start/
        // import choice would greet a failed save + restart
        // with a second, extra anchor gate over no data.
        foreach (var path in new[] { _path, BackupPath, AnchorPath })
        {
            if (!File.Exists(path)) continue;
            string? plannedTarget = planned?.FirstOrDefault(t =>
                t.StartsWith(path + ".corrupt-",
                    StringComparison.Ordinal));
            string target = plannedTarget
                ?? path + ".corrupt-" + stamp;
            int suffix = 1;
            while (File.Exists(target))
                target = path + ".corrupt-" + stamp + "-"
                    + suffix++;
            File.Move(path, target);
            moved.Add(target);
        }
        PruneQuarantine();
        // Our own quarantine move is not an external change.
        _knownGoodMainHash = null;
        _lastExternalMainSignature = null;
        _lastDocumentHash = null;
        _knownAnchorSignature = null;
        _lastAnchorChangeSignature = null;
        return moved;
    }

    /// <summary>Quarantine files kept at most, across the
    /// main, backup and anchor copies: repeated corruption
    /// can never fill the profile (unified cap).</summary>
    public const int MaxQuarantineFiles = 20;

    private void PruneQuarantine()
    {
        try
        {
            string dir = Path.GetDirectoryName(
                Path.GetFullPath(_path))!;
            string[] prefixes =
            {
                Path.GetFileName(_path) + ".corrupt-",
                Path.GetFileName(BackupPath) + ".corrupt-",
                Path.GetFileName(AnchorPath) + ".corrupt-",
            };
            // Age is the capped stamp and numeric suffix,
            // with the actual newest by write time
            // protected: a future stamp or a clock
            // rollback never prunes the real newest copy
            // while planted future copies stand.
            var files = Directory.GetFiles(dir)
                .Where(f => prefixes.Any(p =>
                    Path.GetFileName(f).StartsWith(p,
                        StringComparison.Ordinal)))
                .ToList();
            foreach (string old in QuarantineOrder
                         .PruneCandidates(files,
                             MaxQuarantineFiles,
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
                try { File.Delete(old); }
                catch { /* best effort */ }
        }
        catch { /* pruning never blocks recovery */ }
    }

    /// <summary>Streaming SHA-256 of a data file, capped:
    /// null when it cannot be read whole.</summary>
    private static string? HashFileCapped(string path)
    {
        try
        {
            using var stream = new FileStream(path,
                FileMode.Open, FileAccess.Read,
                FileShare.Read);
            if (stream.Length > MaxDataFileBytes) return null;
            return Convert.ToHexString(
                SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch { return null; }
    }

    /// <summary>Moves quarantined copies back to their
    /// original names after a failed replace/fresh start,
    /// so a failed save never strands the corrupt evidence
    /// away from where the next load expects it. A name
    /// that stands again is never overwritten.</summary>
    public void RestoreQuarantined(
        IReadOnlyList<string> moved)
    {
        foreach (string target in moved)
        {
            // The original is derived only from an expected
            // file name in the expected folder: the first
            // ".corrupt-" in a full path may sit in a
            // directory name, and restoring to that prefix
            // would move evidence to a path nothing reads.
            string? original = null;
            string targetDir = Path.GetDirectoryName(
                Path.GetFullPath(target)) ?? "";
            string targetName = Path.GetFileName(target);
            foreach (string expected in new[]
                     { _path, BackupPath, AnchorPath })
            {
                string expectedDir = Path.GetDirectoryName(
                    Path.GetFullPath(expected)) ?? "";
                if (!string.Equals(targetDir, expectedDir,
                        StringComparison.OrdinalIgnoreCase))
                    continue;
                if (targetName.StartsWith(
                        Path.GetFileName(expected)
                            + ".corrupt-",
                        StringComparison.Ordinal))
                {
                    original = expected;
                    break;
                }
            }
            if (original is null) continue;
            try
            {
                if (File.Exists(target)
                    && !File.Exists(original))
                    File.Move(target, original);
            }
            catch { /* best effort; copy stays quarantined */ }
        }
    }

    public bool Exists => File.Exists(_path) || File.Exists(BackupPath);

    public const long MaxDataFileBytes = 160L * 1024 * 1024;

    private DataDocument LoadFile(string path) =>
        LoadFileWithBytes(path).Document;

    private (DataDocument Document, long PlainBytes,
        string PlainHash, string FileHash, byte[] FileBytes)
        LoadFileWithBytes(string path)
    {
        byte[] fileBytes = AtomicFile.ReadAllBytesCapped(
            path, MaxDataFileBytes);
        string fileHash = Convert.ToHexString(
            SHA256.HashData(fileBytes)).ToLowerInvariant();
        using var doc = JsonDocument.Parse(fileBytes);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object
            || AiGuard.HasDuplicateKeys(root))
            throw new InvalidDataException("Data file is not a JSON object.");
        string Field(string name)
        {
            if (!root.TryGetProperty(name, out var value)
                || value.ValueKind != JsonValueKind.String)
                throw new InvalidDataException($"Data file field '{name}' is missing or not text.");
            return value.GetString() ?? "";
        }
        if (Field("format") != Format)
            throw new InvalidDataException("Data file format not recognised.");
        if (!root.TryGetProperty("version", out var version)
            || version.ValueKind != JsonValueKind.Number
            || !version.TryGetInt32(out int v))
            throw new InvalidDataException("Data file version not supported.");
        if (v > 1)
            // A future wrapper is FutureVersion, with no backup
            // fallback: rolling newer data back to an older
            // backup would silently lose it.
            throw new FutureSchemaException(
                $"Data file wrapper version {v} is newer than this build.");
        if (v != 1)
            throw new InvalidDataException("Data file version not supported.");
        var wrapperKeys = new HashSet<string>();
        foreach (var prop in root.EnumerateObject())
            wrapperKeys.Add(prop.Name);
        if (!wrapperKeys.SetEquals(new[]
                { "format", "version", "wrappedKey", "nonce",
                  "ciphertext" }))
            throw new InvalidDataException(
                "Data file wrapper fields are not the canonical set.");
        // Plaintext bound before allocation: ciphertext can
        // hold at most the 71 MiB document plus the GCM tag,
        // so a 160 MiB wrapper never decrypts into an
        // unbounded plaintext.
        string cipherText = Field("ciphertext");
        if (cipherText.Length
                > ((DocumentBounds.MaxDocumentJsonBytes + 16 + 2)
                    / 3) * 4
            || Field("wrappedKey").Length > 8192
            || Field("nonce").Length > 64)
            throw new InvalidDataException(
                "Data file ciphertext exceeds the document bound.");
        byte[] wrapped = StrictBase64.Decode(Field("wrappedKey"));
        byte[] nonce = StrictBase64.Decode(Field("nonce"));
        byte[] cipher = StrictBase64.Decode(cipherText);
        if (cipher.Length
                > DocumentBounds.MaxDocumentJsonBytes + 16)
            throw new InvalidDataException(
                "Data file ciphertext exceeds the document bound.");
        if (nonce.Length != AesGcmBox.NonceBytes)
            throw new InvalidDataException("Data file nonce is invalid.");
        byte[] key = _wrapper.Unwrap(wrapped);
        try
        {
            if (key.Length != AesGcmBox.KeyBytes)
                throw new InvalidDataException("Data file key is invalid.");
            byte[] plain = AesGcmBox.Decrypt(key, nonce, cipher, Encoding.UTF8.GetBytes(Format));
            if (plain.Length > DocumentBounds.MaxDocumentJsonBytes)
            {
                CryptographicOperations.ZeroMemory(plain);
                throw new InvalidDataException(
                    "Data file plaintext exceeds the document bound.");
            }
            string plainHash = Convert.ToHexString(
                SHA256.HashData(plain)).ToLowerInvariant();
            var document = DocumentJson.DeserializeUtf8(plain);
            CryptographicOperations.ZeroMemory(plain);
            return (document, plain.Length, plainHash, fileHash,
                fileBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}

/// <summary>Strict canonical base64: no whitespace, no missing or
/// excess padding, standard alphabet only, and re-encoding the
/// decoded bytes reproduces the input exactly. A lenient decoder
/// would accept several spellings of the same salt/nonce.</summary>
public static class StrictBase64
{
    public static byte[] Decode(string value)
    {
        if (value is null || value.Length % 4 != 0)
            throw new FormatException("Not canonical base64.");
        foreach (char c in value)
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('+' or '/' or '='))
                throw new FormatException("Not canonical base64.");
        byte[] bytes = Convert.FromBase64String(value);
        if (Convert.ToBase64String(bytes) != value)
            throw new FormatException("Not canonical base64.");
        return bytes;
    }
}

/// <summary>Portable encrypted backup, extension .djnproctor:
/// JSON header line (format, version, KDF params, salt, nonce) followed by
/// AES-256-GCM ciphertext, with the header bytes as AAD. Key from the user's
/// passphrase via PBKDF2-HMAC-SHA256, 600,000 iterations. Import verifies
/// authentication before anything touches current data. API keys are never
/// in the document, so they are never in the backup.</summary>
public static class Backup
{
    public const string Extension = ".djnproctor";
    public const string Format = "djnproctor-backup";
    public const int Iterations = 600_000;
    private const int MinIterations = 100_000;
    // Import bounds unified with Android: 100k..2M iterations, salt 16..64.
    private const int MaxIterations = 2_000_000;
    public const long MaxBackupBytes = 64L * 1024 * 1024;
    private const int SaltBytes = 16;
    public const int MinPassphraseLength = 12;
    public const int MaxPassphraseLength = 256;

    /// <summary>Creation-time passphrase warnings (never a
    /// refusal, never a silent trim): edge whitespace, bidi/
    /// format characters, and NUL/control characters are the
    /// spellings a user cannot reproduce reliably on another
    /// keyboard, so creation asks once before proceeding.
    /// Codes only; the passphrase itself is never echoed.</summary>
    public static IReadOnlyList<string> PassphraseWarnings(
        string passphrase)
    {
        var warnings = new List<string>();
        if (passphrase.Length > 0
            && (char.IsWhiteSpace(passphrase[0])
                || char.IsWhiteSpace(passphrase[^1])))
            warnings.Add("edge_whitespace");
        bool bidiOrFormat = false, control = false;
        bool noncharacter = false;
        // A lone surrogate is not reproducible text at all:
        // warn by name instead of enumerating it as U+FFFD
        // and staying silent.
        if (Validation.HasUnpairedSurrogate(passphrase))
            warnings.Add("lone_surrogate");
        foreach (var rune in passphrase.EnumerateRunes())
        {
            if (Validation.IsFormatRune(rune.Value)
                || rune.Value is >= 0x202A and <= 0x202E
                    or >= 0x2066 and <= 0x2069
                    or 0x2028 or 0x2029)
                bidiOrFormat = true;
            if (Validation.IsNoncharacterRune(rune.Value))
                noncharacter = true;
            if (System.Text.Rune.IsControl(rune)) control = true;
        }
        if (bidiOrFormat) warnings.Add("bidi_or_format");
        if (noncharacter) warnings.Add("noncharacter");
        if (control) warnings.Add("nul_or_control");
        return warnings;
    }

    /// <summary>Passphrase normalisation, unified: NFC. The same
    /// passphrase typed in decomposed (NFD) form on another
    /// keyboard opens the backup; length is judged on the NFC form
    /// and on the raw form, so a file written here is never one
    /// the other platform refuses for length.</summary>
    /// <summary>NFC form, or null when the passphrase carries
    /// a lone surrogate: that is a clean refusal everywhere,
    /// never an ArgumentException out of string.Normalize.</summary>
    public static string? TryNormalizePassphrase(
        string? passphrase) =>
        Validation.HasUnpairedSurrogate(passphrase) ? null
            // U+FFFE makes string.Normalize throw; it
            // normalises around it instead, so a passphrase
            // carrying it is judged (and warned about),
            // never an escaping ArgumentException.
            : Validation.NormalizeSafe(passphrase,
                NormalizationForm.FormC);

    public static string NormalizePassphrase(string passphrase) =>
        TryNormalizePassphrase(passphrase)
            ?? throw new BackupException(
                "backup_passphrase_invalid");

    private static bool PassphraseLengthOk(string passphrase)
    {
        string? normalized = TryNormalizePassphrase(passphrase);
        if (normalized is null) return false;
        // Length is judged after NFC, in runes:
        // six emoji are six symbols, not twelve characters
        // of passphrase.
        int runes = normalized.EnumerateRunes().Count();
        return runes >= MinPassphraseLength
            && runes <= MaxPassphraseLength;
    }

    /// <summary>Import length, unified with Android: a legacy
    /// backup whose passphrase met the old UTF-16-unit count
    /// still opens (six emoji are twelve units), while new
    /// creation above counts runes only.</summary>
    private static bool PassphraseImportLengthOk(string passphrase)
    {
        string? normalized = TryNormalizePassphrase(passphrase);
        if (normalized is null) return false;
        int runes = normalized.EnumerateRunes().Count();
        return (runes >= MinPassphraseLength
                && runes <= MaxPassphraseLength)
            || (normalized.Length >= MinPassphraseLength
                && normalized.Length <= MaxPassphraseLength);
    }

    public static byte[] Export(DataDocument document, string passphrase)
    {
        if (Validation.HasUnpairedSurrogate(passphrase))
            throw new BackupException("backup_passphrase_invalid");
        // A noncharacter (U+FFFE and kin) is refused at
        // creation, not merely warned about: it cannot be
        // typed reliably on another keyboard and some
        // normalisers reject it outright (unified).
        if (passphrase is not null && passphrase
                .EnumerateRunes().Any(r =>
                    Validation.IsNoncharacterRune(r.Value)))
            throw new BackupException(
                "backup_passphrase_noncharacter");
        if (string.IsNullOrEmpty(passphrase)
            || !PassphraseLengthOk(passphrase))
            throw new BackupException(
                $"Passphrase must be {MinPassphraseLength}..{MaxPassphraseLength} characters.");
        passphrase = NormalizePassphrase(passphrase);
        // Unified: no live session (check-in included) is exported.
        if (document.Sessions.Any(x => x.IsLive))
            throw new BackupException(
                "A live session cannot be exported; end it first.");
        // Strict verification before anything is written:
        // the export copy is canonicalised and judged by
        // the same Validate/ValidateStrict a restore
        // applies (ExportableDoc ends with both), so no
        // backup file is produced from a document strict
        // import would refuse. The copy is serialised
        // once, into one exact-size buffer: no
        // serialize-deserialize-reserialize round trip,
        // no second document graph and DOM beside the
        // plaintext at the 64 MiB ceiling.
        DataDocument normalized;
        long plainBytes;
        try
        {
            // Legacy details convert and orphans recover on the
            // export copy; the live document is never mutated.
            normalized = ExportCanonical.ExportableDoc(document);
            if (normalized.SchemaVersion != 1)
                throw new InvalidDataException(
                    "Unsupported schema version "
                    + normalized.SchemaVersion + ".");
            // The exported file must fit the 64 MiB import
            // ceiling: counted through the saturating
            // stream, refused here before key derivation
            // or any ceiling-sized allocation.
            plainBytes = DocumentBounds.JsonBytes(
                normalized, MaxBackupBytes - 4096);
            if (plainBytes > MaxBackupBytes - 4096)
                throw new BackupException(
                    "The document is too large for a 64 MiB backup file; "
                    + "no backup was written.");
        }
        catch (BackupException) { throw; }
        catch (Exception ex)
        {
            throw new BackupException(
                "The current document does not pass strict backup "
                + "verification, so no backup was written: " + ex.Message, ex);
        }
        byte[] salt = RandomNumberGenerator.GetBytes(SaltBytes);
        byte[] nonce = RandomNumberGenerator.GetBytes(AesGcmBox.NonceBytes);
        var header = new JsonObject
        {
            ["format"] = Format,
            ["version"] = 1,
            ["kdf"] = "PBKDF2-HMAC-SHA256",
            ["iterations"] = Iterations,
            ["salt"] = Convert.ToBase64String(salt),
            ["nonce"] = Convert.ToBase64String(nonce),
        };
        byte[] headerBytes = Encoding.UTF8.GetBytes(header.ToJsonString());
        byte[] key = DeriveKey(passphrase, salt, Iterations);
        byte[] plain = DocumentJson.SerializeToUtf8Exact(
            normalized, plainBytes);
        // The validated copy has done its work; only the
        // plaintext stands beside the file buffer now.
        normalized = null!;
        try
        {
            byte[] plainHash = SHA256.HashData(plain);
            var file = new byte[headerBytes.Length + 1
                + plain.Length + AesGcmBox.TagBytes];
            headerBytes.CopyTo(file, 0);
            file[headerBytes.Length] = (byte)'\n';
            AesGcmBox.EncryptInto(key, nonce, plain,
                headerBytes,
                file.AsSpan(headerBytes.Length + 1));
            // Decrypt-verify the exact bytes about to be
            // handed out: the header parses as import
            // parses it, the passphrase derives the key,
            // and the ciphertext decrypts to exactly the
            // strict-validated plaintext (hash compared,
            // decrypted into the plaintext buffer itself,
            // no second document materialised).
            var (vIterations, vSalt, vNonce, vHeader) =
                ParseBackupHeader(file);
            byte[] verifyKey = DeriveKey(
                passphrase, vSalt, vIterations);
            try
            {
                AesGcmBox.DecryptInto(verifyKey, vNonce,
                    file.AsSpan(vHeader.Length + 1),
                    vHeader, plain);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(verifyKey);
            }
            if (!CryptographicOperations.FixedTimeEquals(
                    SHA256.HashData(plain), plainHash))
                throw new BackupException(
                    "backup_content_invalid");
            return file;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>The backup header exactly as import judges
    /// it: canonical field set, format, version, KDF and
    /// parameter bounds. Shared by import and the export
    /// self-verification, so the two can never drift.</summary>
    private static (int Iterations, byte[] Salt,
        byte[] Nonce, byte[] HeaderBytes)
        ParseBackupHeader(byte[] fileBytes)
    {
        int newline = Array.IndexOf(fileBytes, (byte)'\n');
        if (newline <= 0 || newline > 4096)
            throw new BackupException(
                "Not a Djn Proctor backup file.");
        byte[] headerBytes = fileBytes[..newline];
        string HeaderText(JsonElement root, string name)
        {
            if (!root.TryGetProperty(name, out var value)
                || value.ValueKind != JsonValueKind.String)
                throw new BackupException($"Backup header field '{name}' is missing or not text.");
            return value.GetString() ?? "";
        }
        int iterations;
        byte[] salt, nonce;
        try
        {
            using var headerDoc = JsonDocument.Parse(headerBytes);
            var header = headerDoc.RootElement;
            if (header.ValueKind != JsonValueKind.Object)
                throw new BackupException("Backup header is not a JSON object.");
            var headerKeys = new HashSet<string>();
            foreach (var prop in header.EnumerateObject())
                if (!headerKeys.Add(prop.Name))
                    throw new BackupException("Backup header field is duplicated.");
            if (!headerKeys.SetEquals(new[]
                    { "format", "version", "kdf", "iterations", "salt", "nonce" }))
                throw new BackupException("Backup header fields are not the canonical set.");
            if (HeaderText(header, "format") != Format)
                throw new BackupException("Not a Djn Proctor backup file.");
            if (!header.TryGetProperty("version", out var version)
                || version.ValueKind != JsonValueKind.Number
                || !version.TryGetInt32(out int v))
                throw new BackupException("Backup version not supported.");
            if (v > 1)
                throw new BackupException(
                    "backup_version_unsupported",
                    new FutureSchemaException(
                        "Backup version " + v + " is not supported."));
            if (v != 1)
                throw new BackupException("Backup version not supported.");
            if (HeaderText(header, "kdf") != "PBKDF2-HMAC-SHA256")
                throw new BackupException("Backup key derivation not supported.");
            if (!header.TryGetProperty("iterations", out var iterValue)
                || iterValue.ValueKind != JsonValueKind.Number
                || !iterValue.TryGetInt32(out iterations))
                throw new BackupException("Backup key derivation parameters are invalid.");
            if (iterations is < MinIterations or > MaxIterations)
                throw new BackupException("Backup key derivation parameters out of range.");
            salt = StrictBase64.Decode(HeaderText(header, "salt"));
            nonce = StrictBase64.Decode(HeaderText(header, "nonce"));
        }
        catch (BackupException) { throw; }
        catch (Exception ex) when (ex is JsonException
            or InvalidOperationException or KeyNotFoundException)
        {
            throw new BackupException("backup_header_invalid", ex);
        }
        catch (FormatException ex)
        {
            throw new BackupException("Backup header is incomplete.", ex);
        }
        if (salt.Length is < 16 or > 64 || nonce.Length != AesGcmBox.NonceBytes)
            throw new BackupException("Backup header parameters are invalid.");
        return (iterations, salt, nonce, headerBytes);
    }

    public static DataDocument Import(
        byte[] fileBytes, string passphrase, bool allowStrongerLock = false)
    {
        if (fileBytes is null || fileBytes.Length > MaxBackupBytes)
            throw new BackupException("Backup file exceeds the size limit.");
        // A lone surrogate is refused cleanly instead of being
        // silently folded to U+FFFD, which would make two
        // different passphrases equal (unified).
        if (Validation.HasUnpairedSurrogate(passphrase))
            throw new BackupException("backup_passphrase_invalid");
        if (passphrase is null || !PassphraseImportLengthOk(passphrase))
            throw new BackupException(
                $"Passphrase must be {MinPassphraseLength}..{MaxPassphraseLength} characters.");
        var (iterations, salt, nonce, headerBytes) =
            ParseBackupHeader(fileBytes);
        // The ciphertext stays a span of the file bytes:
        // no second ceiling-sized copy beside them.
        ReadOnlySpan<byte> cipher =
            fileBytes.AsSpan(headerBytes.Length + 1);
        // Ciphertext shape before any key derivation: a
        // body shorter than the GCM tag (or past the
        // plaintext bound) is refused without running the
        // KDF at all, so a malformed file cannot buy
        // 600k-2M PBKDF2 iterations per candidate form.
        if (cipher.Length < AesGcmBox.TagBytes
            || cipher.Length
                > DocumentBounds.MaxBackupPlaintextBytes
                    + AesGcmBox.TagBytes)
            throw new BackupException("backup_content_invalid");

        // NFC first (unified); the raw form is tried second so a
        // backup written before normalisation, or on a platform
        // that stored the decomposed form, still opens.
        string normalized = NormalizePassphrase(passphrase);
        // Legacy forms: the raw entry, and the decomposed
        // (NFD) form a pre-normalisation backup may have
        // been written with, so typing the composed form
        // still opens it.
        string decomposed = Validation.NormalizeSafe(
            passphrase, NormalizationForm.FormD);
        var candidates = new[] { normalized, passphrase,
                decomposed }
            .Distinct(StringComparer.Ordinal).ToArray();
        foreach (string candidate in candidates)
        {
            byte[] key = DeriveKey(candidate, salt, iterations);
            try
            {
                byte[] plain = AesGcmBox.Decrypt(key, nonce, cipher, headerBytes);
                try
                {
                    if (plain.Length
                            > DocumentBounds.MaxBackupPlaintextBytes)
                        throw new BackupException(
                            "backup_content_invalid");
                    // Straight from the decrypted UTF-8:
                    // no UTF-16 copy of the whole document.
                    var doc = DocumentJson
                        .DeserializeStrictUtf8(plain);
                    DocumentBounds.SanitizeImported(doc, allowStrongerLock);
                    return doc;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plain);
                }
            }
            catch (CryptographicException)
            {
                // Wrong form or wrong passphrase: try the next form.
                continue;
            }
            catch (FutureSchemaException ex)
            {
                throw new BackupException(
                    "Backup was written by a newer version; update the app "
                    + "to import it. Nothing was imported.", ex);
            }
            catch (Exception ex) when (ex is InvalidDataException
                or JsonException or InvalidOperationException
                or KeyNotFoundException or FormatException
                or System.Text.DecoderFallbackException)
            {
                throw new BackupException(
                    "backup_content_invalid", ex);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
        throw new BackupException(
            "Backup could not be opened: wrong passphrase or the file was altered.");
    }

    private static byte[] DeriveKey(string passphrase, byte[] salt, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(passphrase), salt, iterations,
            HashAlgorithmName.SHA256, AesGcmBox.KeyBytes);
}
