using DPorch.Runtime.Python;
using Python.Runtime;

namespace DPorch.Runtime.Tests.Python;

/// <summary>
///     Tests for how PythonDllLocator selects a Python DLL. They use empty files, so Python is not required.
/// </summary>
public sealed class PythonDllLocatorTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"dporch-locator-tests-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, true);
    }

    private string NewInstall(string name, params string[] fileNames)
    {
        var dir = Path.Combine(_tempDir, name);
        Directory.CreateDirectory(dir);

        foreach (var fileName in fileNames)
            File.WriteAllText(Path.Combine(dir, fileName), string.Empty);

        return dir;
    }

    private static PythonDllSearchResult Find(string[] pathDirs, string[] registeredDirs)
    {
        return PythonDllLocator.Find(pathDirs, registeredDirs, _ => true);
    }

    [Fact]
    public void SupportedVersions_HaveMemoryLayoutInPythonNet()
    {
        // Python.NET can only load a version it has this type for, whatever version range it reports
        var pythonNet = typeof(PythonEngine).Assembly;

        foreach (var version in new[] { PythonDllLocator.MinSupportedVersion, PythonDllLocator.MaxSupportedVersion })
            Assert.NotNull(pythonNet.GetType($"Python.Runtime.TypeOffset{version.Major}{version.Minor}"));
    }

    [Fact]
    public void Find_SeveralInPath_SelectsFirstRatherThanNewest()
    {
        var first = NewInstall("first", "python.exe", "python311.dll");
        var second = NewInstall("second", "python.exe", "python312.dll");

        Assert.Equal(Path.Combine(first, "python311.dll"), Find([first, second], []).DllPath);
    }

    [Fact]
    public void Find_InPathAndRegistered_SelectsPath()
    {
        var inPath = NewInstall("path", "python.exe", "python311.dll");
        var registered = NewInstall("registered", "python.exe", "python312.dll");

        Assert.Equal(Path.Combine(inPath, "python311.dll"), Find([inPath], [registered]).DllPath);
    }

    [Fact]
    public void Find_SeveralRegistered_SelectsNewest()
    {
        var older = NewInstall("older", "python.exe", "python311.dll");
        var newer = NewInstall("newer", "python.exe", "python312.dll");

        Assert.Equal(Path.Combine(newer, "python312.dll"), Find([], [newer, older]).DllPath);
        Assert.Equal(Path.Combine(newer, "python312.dll"), Find([], [older, newer]).DllPath);
    }

    [Fact]
    public void Find_UnsupportedVersionInPath_IsReportedAndSkipped()
    {
        var max = PythonDllLocator.MaxSupportedVersion;
        var tooNewName = $"python3{max.Minor + 1}.dll";
        var tooNew = NewInstall("too-new", "python.exe", tooNewName);
        var tooOld = NewInstall("too-old", "python.exe", "python310.dll");
        var supported = NewInstall("supported", "python.exe", $"python3{max.Minor}.dll");

        var result = Find([tooNew, tooOld], [supported]);

        Assert.Equal(Path.Combine(supported, $"python3{max.Minor}.dll"), result.DllPath);
        Assert.Equal([Path.Combine(tooNew, tooNewName), Path.Combine(tooOld, "python310.dll")],
            result.UnusableDllPaths);
    }

    [Fact]
    public void Find_OnlyUnsupportedVersion_ReturnsNoDllAndReportsItOnce()
    {
        var tooOld = NewInstall("too-old", "python.exe", "python310.dll");

        // The same installation is usually both in PATH and registered
        var result = Find([tooOld], [tooOld]);

        Assert.Null(result.DllPath);
        Assert.Single(result.UnusableDllPaths);
    }

    [Fact]
    public void Find_DllThatCannotBeLoaded_IsReportedAndSkipped()
    {
        var wrongArchitecture = NewInstall("x86", "python.exe", "python312.dll");
        var loadable = NewInstall("x64", "python.exe", "python311.dll");

        var result = PythonDllLocator.Find([wrongArchitecture, loadable], [], path => !path.Contains("x86"));

        Assert.Equal(Path.Combine(loadable, "python311.dll"), result.DllPath);
        Assert.Equal([Path.Combine(wrongArchitecture, "python312.dll")], result.UnusableDllPaths);
    }

    [Theory]
    [InlineData("python3.dll")]
    [InlineData("python313t.dll")]
    [InlineData("python312_d.dll")]
    public void Find_OtherPythonDlls_AreIgnored(string fileName)
    {
        var result = Find([NewInstall("other", "python.exe", fileName)], []);

        Assert.Null(result.DllPath);
        Assert.Empty(result.UnusableDllPaths);
    }

    [Fact]
    public void Find_DllWithoutPythonExecutable_IsIgnored()
    {
        Assert.Null(Find([NewInstall("bundled", "python312.dll")], []).DllPath);
    }

    [Fact]
    public void Find_MissingDirectory_ReturnsNoDll()
    {
        Assert.Null(Find([Path.Combine(_tempDir, "missing")], []).DllPath);
    }

    [Theory]
    [InlineData("python312.dll", true, PythonDllStatus.Usable)]
    [InlineData("python312.dll", false, PythonDllStatus.NotLoadable)]
    [InlineData("python310.dll", true, PythonDllStatus.UnsupportedVersion)]
    [InlineData("PYTHON310.DLL", true, PythonDllStatus.UnsupportedVersion)]
    [InlineData("custom.dll", true, PythonDllStatus.Usable)]
    public void GetStatus_ExistingFile_ReflectsVersionAndLoadability(string fileName,
        bool isLoadable,
        PythonDllStatus expected)
    {
        var dllPath = Path.Combine(NewInstall("install", fileName), fileName);

        Assert.Equal(expected, PythonDllLocator.GetStatus(dllPath, _ => isLoadable));
    }

    [Fact]
    public void GetStatus_NoSuchFile_IsMissing()
    {
        Assert.Equal(PythonDllStatus.Missing, PythonDllLocator.GetStatus(Path.Combine(_tempDir, "python312.dll")));
    }

    [Fact]
    public void GetStatus_FileThatIsNotADll_IsNotLoadable()
    {
        if (!OperatingSystem.IsWindows())
            return; // The file format is only checked on Windows

        var dllPath = Path.Combine(NewInstall("install", "python312.dll"), "python312.dll");

        Assert.Equal(PythonDllStatus.NotLoadable, PythonDllLocator.GetStatus(dllPath));
    }

    [Fact]
    public void Find_OnThisComputer_ReturnsExistingDllOrNull()
    {
        var result = PythonDllLocator.Find();

        Assert.True(result.DllPath == null || File.Exists(result.DllPath));
    }
}
