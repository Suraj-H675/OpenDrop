using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using System.Runtime.InteropServices;
using OpenDrop.Windows;
using Windows.Storage;

internal static class GrantedFileInspectionTests
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateDirectoryW(string path, IntPtr securityAttributes);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(string newName, string existingName, IntPtr reserved);

    private static async Task CreateFile(string path, byte[] data)
    {
        using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        await file.WriteAsync(data);
    }

    private static void Require(bool condition, string caseName)
    {
        if (!condition) throw new InvalidOperationException(caseName);
    }

    private static async Task Refuses(Func<Task> action, string caseName)
    {
        try { await action(); }
        catch (InvalidDataException) { return; }
        throw new InvalidOperationException(caseName);
    }

    private static async Task Main(string[] args)
    {
#if !OPENDROP_SYNTHETIC_ONLY
#error This executable is synthetic-only and must not enter the app.
#endif
        string? expectedOutput = Assembly.GetExecutingAssembly().GetCustomAttributes<AssemblyMetadataAttribute>()
            .Single(attribute => attribute.Key == "OpenDropFixtureRoot").Value;
        Require(args.Length == 0 && expectedOutput is not null && Path.IsPathFullyQualified(expectedOutput) && string.Equals(
            Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory), expectedOutput,
            StringComparison.OrdinalIgnoreCase), "exact synthetic build output required");
        EnrollmentSessionTests.Run();
        // Only freshly allocated synthetic fixture. No user-supplied path,
        // device, provider, networking, or recursive fixture removal.
        var root = Path.Combine(AppContext.BaseDirectory, "fixture-" + Guid.NewGuid().ToString("N"));
        Require(CreateDirectoryW(root, IntPtr.Zero), "exclusive synthetic directory creation");
        var data = new byte[] { 0, 42, 255, 10, 11, 13 };
        var path = Path.Combine(root, "selected.bin");
        await CreateFile(path, data);
        StorageFile selected = await StorageFile.GetFileFromPathAsync(path);
        GrantedInspectionSessionTests.Run(selected);
        var result = await GrantedFileInspection.InspectAsync(selected, CancellationToken.None);
        Require(result.Name == "selected.bin" && result.Bytes == data.Length &&
                result.Sha256 == Convert.ToHexString(SHA256.HashData(data)), "actual selected file and digest");

        var empty = Path.Combine(root, "empty.bin");
        await CreateFile(empty, Array.Empty<byte>());
        var zero = await GrantedFileInspection.InspectAsync(await StorageFile.GetFileFromPathAsync(empty),
            CancellationToken.None);
        Require(zero.Bytes == 0 && zero.Sha256 == Convert.ToHexString(SHA256.HashData(Array.Empty<byte>())),
            "zero-byte digest");

        var multiple = new byte[131073];
        for (int i = 0; i < multiple.Length; i++) multiple[i] = (byte)(i % 251);
        var multiPath = Path.Combine(root, "multi.bin");
        await CreateFile(multiPath, multiple);
        var multi = await GrantedFileInspection.InspectAsync(await StorageFile.GetFileFromPathAsync(multiPath),
            CancellationToken.None);
        Require(multi.Bytes == multiple.Length && multi.Sha256 == Convert.ToHexString(SHA256.HashData(multiple)),
            "multi-chunk exact digest and trailing EOF");

        var large = Path.Combine(root, "large.bin");
        using (var handle = File.Open(large, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            handle.SetLength(GrantedFileInspection.MaxBytes + 1);
        var oversized = await StorageFile.GetFileFromPathAsync(large);
        await Refuses(() => GrantedFileInspection.InspectAsync(oversized, CancellationToken.None),
            "oversized file refused");

        using (var writer = File.Open(path, FileMode.Open, FileAccess.Write, FileShare.Read))
            await Refuses(() => GrantedFileInspection.InspectAsync(selected, CancellationToken.None),
                "file with existing write handle refused");
        Require(CreateHardLinkW(Path.Combine(root, "alias.bin"), path, IntPtr.Zero),
            "exclusive hardlink fixture creation");
        await Refuses(() => GrantedFileInspection.InspectAsync(selected, CancellationToken.None),
            "multiple hardlinks refused");

        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        try
        {
            await GrantedFileInspection.InspectAsync(selected, canceled.Token);
            throw new InvalidOperationException("canceled inspection returned result");
        }
        catch (OperationCanceledException) { }
        Console.WriteLine("Granted-file inspection: 7 synthetic cases passed.");
    }
}
