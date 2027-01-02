using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Python.Runtime;

namespace DPorch.Runtime.Python;

/// <summary>
///     Finds the DLL of a Python installation that <see cref="PythonGil" /> can use.
/// </summary>
/// <remarks>
///     Searches the directories in PATH, then the installations registered with Windows (PEP 514). On other
///     operating systems nothing is found, because Python is not distributed as a DLL there.
/// </remarks>
public static partial class PythonDllLocator
{
    const string PathVariableName = "PATH";
    const string PythonExecutableName = "python.exe";
    const string PythonDllPattern = "python3*.dll";
    const string PythonRegistryKey = @"Software\Python";
    const string InstallPathKeyName = "InstallPath";

    /// <summary>
    ///     Gets the oldest Python version (major and minor) that the Python.NET runtime supports.
    /// </summary>
    /// <remarks>
    ///     Not taken from <see cref="PythonEngine.MinSupportedVersion" />, because Python.NET 3.2.1 reports 3.10
    ///     there but can only load 3.11 and later.
    /// </remarks>
    public static Version MinSupportedVersion { get; } = new(3, 11);

    /// <summary>
    ///     Gets the newest Python version (major and minor) that the Python.NET runtime supports.
    /// </summary>
    public static Version MaxSupportedVersion { get; } =
        new(PythonEngine.MaxSupportedVersion.Major, PythonEngine.MaxSupportedVersion.Minor);

    /// <summary>
    ///     Searches this computer for a Python DLL that the current process can load.
    /// </summary>
    public static PythonDllSearchResult Find()
    {
        return Find(GetPathDirectories(), OperatingSystem.IsWindows() ? GetRegisteredDirectories() : [],
            IsForCurrentArchitecture);
    }

    /// <summary>
    ///     Checks whether <see cref="PythonGil" /> can be expected to load the DLL at a path.
    /// </summary>
    /// <remarks>
    ///     The version is read from the file name. A DLL with any other name is left for Python.NET to judge.
    /// </remarks>
    public static PythonDllStatus GetStatus(string dllPath)
    {
        // Only Windows uses DLLs in the format that the architecture check understands
        return GetStatus(dllPath, path => !OperatingSystem.IsWindows() || IsForCurrentArchitecture(path));
    }

    internal static PythonDllStatus GetStatus(string dllPath, Func<string, bool> isLoadable)
    {
        if (!File.Exists(dllPath))
            return PythonDllStatus.Missing;

        if (TryGetVersion(dllPath) is { } version && !IsSupported(version))
            return PythonDllStatus.UnsupportedVersion;

        return isLoadable(dllPath) ? PythonDllStatus.Usable : PythonDllStatus.NotLoadable;
    }

    /// <summary>
    ///     Selects a Python DLL from the provided installation directories.
    /// </summary>
    /// <param name="pathDirs"> Directories searched first. The first one with a usable DLL is selected. </param>
    /// <param name="registeredDirs">
    ///     Directories searched if none of <paramref name="pathDirs" /> has a usable DLL. The newest version among
    ///     them is selected.
    /// </param>
    /// <param name="isLoadable"> Determines whether the current process can load the DLL at a path. </param>
    internal static PythonDllSearchResult Find(IEnumerable<string> pathDirs,
        IEnumerable<string> registeredDirs,
        Func<string, bool> isLoadable)
    {
        var unusableDlls = new List<string>();

        // PATH order is the user's own choice of which Python comes first, so it outranks the version
        var dllPath = pathDirs.Select(FindNewestInDirectory).FirstOrDefault(dll => dll != null)
                      ?? registeredDirs.Select(FindNewestInDirectory).OfType<PythonDll>().MaxBy(dll => dll.Version);

        return new PythonDllSearchResult(dllPath?.Path,
            unusableDlls.Distinct(StringComparer.OrdinalIgnoreCase).ToList());

        PythonDll? FindNewestInDirectory(string dir)
        {
            var usableDlls = new List<PythonDll>();

            foreach (var dll in GetPythonDlls(dir))
                if (IsSupported(dll.Version) && isLoadable(dll.Path))
                    usableDlls.Add(dll);
                else
                    unusableDlls.Add(dll.Path);

            return usableDlls.MaxBy(dll => dll.Version);
        }
    }

    static List<PythonDll> GetPythonDlls(string dir)
    {
        try
        {
            // Other programs ship a Python DLL without the standard library. An installation has python.exe too
            if (!File.Exists(Path.Combine(dir, PythonExecutableName)))
                return [];

            return Directory.EnumerateFiles(dir, PythonDllPattern)
                .Select(path => TryGetVersion(path) is { } version ? new PythonDll(path, version) : null)
                .OfType<PythonDll>()
                .ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    static Version? TryGetVersion(string dllPath)
    {
        var match = PythonDllRegex().Match(Path.GetFileName(dllPath));

        return match.Success ? new Version(3, int.Parse(match.Groups[1].Value)) : null;
    }

    static bool IsSupported(Version version)
    {
        return version >= MinSupportedVersion && version <= MaxSupportedVersion;
    }

    static IEnumerable<string> GetPathDirectories()
    {
        var pathVar = Environment.GetEnvironmentVariable(PathVariableName) ?? string.Empty;

        // Relative entries would load a DLL from whichever directory the user happens to be in
        return pathVar.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(dir => dir.Trim('"'))
            .Where(Path.IsPathFullyQualified);
    }

    /// <summary>
    ///     Gets the directories stored under Software\Python\[Company]\[Tag]\InstallPath.
    /// </summary>
    [SupportedOSPlatform("windows")]
    static List<string> GetRegisteredDirectories()
    {
        var dirs = new List<string>();

        foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var pythonKey = root.OpenSubKey(PythonRegistryKey);

                foreach (var company in pythonKey?.GetSubKeyNames() ?? [])
                {
                    using var companyKey = pythonKey!.OpenSubKey(company);

                    foreach (var tag in companyKey?.GetSubKeyNames() ?? [])
                    {
                        using var installKey = companyKey!.OpenSubKey($@"{tag}\{InstallPathKeyName}");

                        if (installKey?.GetValue(null) is string dir && Path.IsPathFullyQualified(dir))
                            dirs.Add(dir);
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                           or System.Security.SecurityException)
            {
                // An unreadable part of the registry must not hide installations registered elsewhere
            }

        return dirs;
    }

    static bool IsForCurrentArchitecture(string dllPath)
    {
        try
        {
            using var stream = File.OpenRead(dllPath);
            using var reader = new PEReader(stream);
            var machine = reader.PEHeaders.CoffHeader.Machine;

            return RuntimeInformation.ProcessArchitecture switch
            {
                Architecture.X64 => machine == Machine.Amd64,
                Architecture.X86 => machine == Machine.I386,
                Architecture.Arm64 => machine == Machine.Arm64,
                _ => false
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or BadImageFormatException)
        {
            return false;
        }
    }

    // Matches python311.dll, but not python3.dll (stable ABI only) or python313t.dll (free-threaded)
    [GeneratedRegex(@"^python3(\d{1,3})\.dll$", RegexOptions.IgnoreCase)]
    private static partial Regex PythonDllRegex();

    sealed record PythonDll(string Path, Version Version);
}

/// <summary>
///     Whether a Python DLL can be used, and if not, why.
/// </summary>
public enum PythonDllStatus
{
    Usable,
    Missing,
    UnsupportedVersion,

    /// <summary> Not a DLL, or built for another processor architecture. </summary>
    NotLoadable
}

/// <summary>
///     The outcome of a <see cref="PythonDllLocator" /> search.
/// </summary>
/// <param name="DllPath"> Path to the selected DLL, or <c> null </c> if no usable one was found. </param>
/// <param name="UnusableDllPaths">
///     Python DLLs that were found but have an unsupported version or are for another processor architecture.
/// </param>
public sealed record PythonDllSearchResult(string? DllPath, IReadOnlyList<string> UnusableDllPaths);
