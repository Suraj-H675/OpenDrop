using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Windows.ApplicationModel;

namespace OpenDrop.Windows;

// Fixed bridge, loaded only from the OS-reported package directory. The Rust
// side independently admits the exact product package and own primary token.
internal static class EnrollmentNativeBridge
{
    private const uint SearchDllLoadDir = 0x00000100;
    private const uint SearchSystem32 = 0x00000800;
    private const string Family = "org.opendrop.OpenDrop_7m2fv85nznh1c";

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr LoadLibraryExW(string file, IntPtr reserved, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern uint GetModuleFileNameW(IntPtr module, StringBuilder path, uint capacity);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr GetProcAddress(IntPtr module, string name);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate uint Entry();

    // The native module and delegates intentionally live until normal process exit;
    // never unload a DLL while an outstanding synchronous call may still use it.
    private sealed record Bridge(IntPtr Module, Entry Status, Entry Setup);
    private static readonly Lazy<Bridge> Instance = new(Load);

    private static Bridge Load()
    {
        var package = Package.Current;
        var id = package.Id;
        if (id.FamilyName != Family || id.Name != "org.opendrop.OpenDrop" ||
            id.Publisher != "CN=OpenDropDevelopment" ||
            id.Version.Major != 0 || id.Version.Minor != 1 || id.Version.Build != 0 ||
            id.Version.Revision != 0 || RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new InvalidOperationException("OpenDrop package identity is unavailable.");
        string root = package.InstalledLocation.Path;
        if (!Path.IsPathFullyQualified(root))
            throw new InvalidOperationException("OpenDrop package directory is unavailable.");
        string exact = Path.Combine(root, "OpenDropEnrollment.dll");
        var module = LoadLibraryExW(exact, IntPtr.Zero, SearchDllLoadDir | SearchSystem32);
        if (module == IntPtr.Zero)
            throw new InvalidOperationException("OpenDrop enrollment module is unavailable.");
        var actual = new StringBuilder(32768);
        uint length = GetModuleFileNameW(module, actual, (uint)actual.Capacity);
        if (length == 0 || length >= actual.Capacity ||
            !string.Equals(actual.ToString(), exact, StringComparison.Ordinal))
            throw new InvalidOperationException("OpenDrop enrollment module identity is unavailable.");
        var status = GetProcAddress(module, "opendrop_identity_status_v1");
        var setup = GetProcAddress(module, "opendrop_identity_setup_v1");
        if (status == IntPtr.Zero || setup == IntPtr.Zero)
            throw new InvalidOperationException("OpenDrop enrollment interface is unavailable.");
        return new Bridge(module, Marshal.GetDelegateForFunctionPointer<Entry>(status),
            Marshal.GetDelegateForFunctionPointer<Entry>(setup));
    }

    internal static EnrollmentReport Run(EnrollmentOperation operation)
    {
        if (operation != EnrollmentOperation.Status && operation != EnrollmentOperation.Setup)
            return EnrollmentReport.Uncertain;
        Bridge bridge;
        try { bridge = Instance.Value; }
        catch { return EnrollmentReport.Blocked; }
        try
        {
            uint answer = operation == EnrollmentOperation.Status ? bridge.Status() : bridge.Setup();
            return Enum.IsDefined((EnrollmentReport)answer) ? (EnrollmentReport)answer : EnrollmentReport.Uncertain;
        }
        catch { return EnrollmentReport.Uncertain; }
    }
}