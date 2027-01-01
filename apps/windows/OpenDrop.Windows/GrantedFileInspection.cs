using System;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using Windows.Storage;
using WinRT;

namespace OpenDrop.Windows;

internal static class GrantedFileInspection
{
    internal const long MaxBytes = 64L * 1024 * 1024;
    internal sealed record Result(string Name, long Bytes, string Sha256);

    // SDK windowsstoragecom.h: IUnknown, not IInspectable. Both handles come
    // from this same StorageFile; Path is never used to open a file.
    [ComImport, Guid("5CA296B2-2C25-4D22-B785-B885C8201E6A")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IStorageItemHandleAccess
    {
        [PreserveSig]
        int Create(uint access, uint sharing, uint options, IntPtr oplockHandler, out IntPtr handle);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileId
    {
        internal ulong Volume, Low, High;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileBasic
    {
        internal long Creation, Access, Write, Change;
        internal uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileStandard
    {
        internal long AllocationSize, EndOfFile;
        internal uint Links;
        internal byte DeletePending, Directory;
    }

    private sealed record Snapshot(ulong Volume, ulong Low, ulong High, string GuidPath,
        long Bytes, long Creation, long Write, long Change, uint Attributes);

    // Directory, device, reparse, offline, recall-on-open/EA,
    // recall-on-data-access. Unknown/delayed content is deliberately refused.
    private const uint UnsafeAttributes = 0x10 | 0x40 | 0x400 | 0x1000 | 0x40000 | 0x400000;

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern uint GetFileType(SafeFileHandle handle);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint GetDriveTypeW(string root);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path,
        uint capacity, uint flags);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeInformationByHandleW(SafeFileHandle handle,
        IntPtr volumeName, uint volumeNameSize, out uint volumeSerial, out uint maximumComponent,
        out uint flags, StringBuilder fileSystemName, uint fileSystemNameSize);
    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryId(SafeFileHandle handle, int kind, out FileId info, uint size);
    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryBasic(SafeFileHandle handle, int kind, out FileBasic info, uint size);
    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryStandard(SafeFileHandle handle, int kind, out FileStandard info, uint size);

    private static InvalidDataException Refused() => new("The selected file cannot be safely inspected.");

    internal static async Task<Result> InspectAsync(StorageFile file, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        // Explicit marshaling across apartments. Never abandon the synchronous
        // broker Create call on timeout; the caller waits for this task to drain.
        using var grant = file.AsAgile();
        return await Task.Run(async () =>
        {
            cancellation.ThrowIfCancellationRequested();
            var selected = grant.Get();
            return await InspectGrantedAsync(selected, cancellation).ConfigureAwait(false);
        }).ConfigureAwait(false);
    }

    private static SafeFileHandle Open(IStorageItemHandleAccess access, uint rights, uint options)
    {
        int result = access.Create(rights, 1, options, IntPtr.Zero, out var raw); // HSO_SHARE_READ
        var handle = new SafeFileHandle(raw, ownsHandle: true);
        if (result == 0 && !handle.IsInvalid) return handle;
        handle.Dispose();
        throw Refused();
    }

    private static string FinalPath(SafeFileHandle handle, uint flags)
    {
        var buffer = new StringBuilder(32768);
        uint chars = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, flags);
        if (chars == 0 || chars >= buffer.Capacity || chars != buffer.Length) throw Refused();
        return buffer.ToString();
    }

    private static Snapshot Capture(SafeFileHandle handle, string selectedPath)
    {
        if (GetFileType(handle) != 1 || Marshal.SizeOf<FileId>() != 24 ||
            Marshal.SizeOf<FileBasic>() != 40 || Marshal.SizeOf<FileStandard>() != 24 ||
            !QueryId(handle, 18, out var id, 24) ||
            !QueryBasic(handle, 0, out var basic, 40) ||
            !QueryStandard(handle, 1, out var standard, 24) ||
            standard.Directory != 0 || standard.DeletePending != 0 || standard.Links != 1 ||
            (basic.Attributes & UnsafeAttributes) != 0 ||
            standard.EndOfFile < 0 || standard.EndOfFile > MaxBytes) throw Refused();

        var fileSystem = new StringBuilder(32);
        if (!GetVolumeInformationByHandleW(handle, IntPtr.Zero, 0, out _, out _, out _,
                fileSystem, (uint)fileSystem.Capacity) || fileSystem.ToString() != "NTFS") throw Refused();
        string guidPath = FinalPath(handle, 1); // VOLUME_NAME_GUID, normalized
        const string prefix = @"\\?\Volume{";
        int end = guidPath.IndexOf("}\\", StringComparison.Ordinal);
        if (!guidPath.StartsWith(prefix, StringComparison.Ordinal) || end != prefix.Length + 36 ||
            !Guid.TryParseExact(guidPath.Substring(prefix.Length, 36), "D", out _) ||
            GetDriveTypeW(guidPath[..(end + 2)]) != 3) throw Refused(); // DRIVE_FIXED
        // A provider returning a redirected/other named object is not accepted.
        if (!string.Equals(FinalPath(handle, 0), @"\\?\" + selectedPath,
                StringComparison.Ordinal)) throw Refused();
        return new Snapshot(id.Volume, id.Low, id.High, guidPath, standard.EndOfFile,
            basic.Creation, basic.Write, basic.Change, basic.Attributes);
    }

    private static async Task<Result> InspectGrantedAsync(StorageFile selected, CancellationToken cancellation)
    {
        string path = selected.Path;
        string name = selected.Name;
        if (path.Length < 4 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\' ||
            path.IndexOf(':', 2) >= 0 || GetDriveTypeW(path[..3]) != 3 ||
            string.IsNullOrEmpty(name) || !string.Equals(Path.GetFileName(path), name, StringComparison.Ordinal) ||
            (selected.Attributes & (global::Windows.Storage.FileAttributes.Directory |
                global::Windows.Storage.FileAttributes.LocallyIncomplete)) != 0) throw Refused();
        foreach (char ch in name)
        {
            if (char.IsControl(ch) || char.GetUnicodeCategory(ch) == UnicodeCategory.Format ||
                ch == '/' || ch == '\\' || ch == ':') throw Refused();
        }
        cancellation.ThrowIfCancellationRequested();
        var broker = selected.As<IStorageItemHandleAccess>();
        try
        {
            using var metadata = Open(broker, 0x80, 0); // HAO_READ_ATTRIBUTES
            var before = Capture(metadata, path);
            cancellation.ThrowIfCancellationRequested();
            using var content = Open(broker, 0x120089, 0x40000000); // HAO_READ, HO_OVERLAPPED
            if (Capture(content, path) != before) throw Refused();
            cancellation.ThrowIfCancellationRequested();

            // FileStream owns the safe handle; all overlapped reads are awaited
            // before disposal. Check both the exact length and trailing EOF.
            using var stream = new FileStream(content, FileAccess.Read, 1, isAsync: true);
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var bytes = new byte[65536];
            long total = 0;
            try
            {
                while (total < before.Bytes)
                {
                    int want = (int)Math.Min(bytes.Length, before.Bytes - total);
                    int count = await stream.ReadAsync(bytes.AsMemory(0, want), cancellation).ConfigureAwait(false);
                    if (count <= 0 || count > want) throw Refused();
                    hash.AppendData(bytes, 0, count);
                    total += count;
                }
                if (await stream.ReadAsync(bytes.AsMemory(0, 1), cancellation).ConfigureAwait(false) != 0 ||
                    Capture(content, path) != before || Capture(metadata, path) != before) throw Refused();
                cancellation.ThrowIfCancellationRequested();
                return new Result(name, total, Convert.ToHexString(hash.GetHashAndReset()));
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        finally
        {
            GC.KeepAlive(broker);
            GC.KeepAlive(selected);
        }
    }
}
