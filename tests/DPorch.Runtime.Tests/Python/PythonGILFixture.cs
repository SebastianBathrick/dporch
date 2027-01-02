using DPorch.Runtime.Python;
using DPorch.Runtime.Tests.TestHelpers;

namespace DPorch.Runtime.Tests.Python;

/// <summary>
///     xUnit fixture that initializes the Python GIL for tests.
/// </summary>
/// <remarks>
///     This fixture handles the Python runtime lifecycle for tests.
///     Use with <see cref="PythonGILCollection" /> to share across test classes.
/// </remarks>
public class PythonGILFixture : IDisposable
{
    private const string RelativeScriptDirectory = "Python/PythonGILTestScripts";

    public PythonGILFixture()
    {
        PythonPath = PythonDllLocator.Find().DllPath ?? throw new FileNotFoundException(
            $"These tests need Python {PythonDllLocator.MinSupportedVersion} to " +
            $"{PythonDllLocator.MaxSupportedVersion}, in PATH or registered with Windows by its installer.");

        var scriptsDir = GetTestScriptsDirectory();

        // Create scripts directory if it doesn't exist
        if (!Directory.Exists(scriptsDir)) Directory.CreateDirectory(scriptsDir);

        PythonGil.Initialize(PythonPath, scriptsDir, NullLogger.Instance);
    }

    /// <summary>
    ///     Gets the path to the Python DLL.
    /// </summary>
    public string PythonPath { get; }

    /// <summary>
    ///     Shuts down the Python GIL if it was initialized.
    /// </summary>
    public void Dispose()
    {
        if (PythonGil.IsInitialized) PythonGil.Shutdown();
    }

    /// <summary>
    ///     Gets the directory path where test Python scripts should be placed.
    /// </summary>
    public static string GetTestScriptsDirectory()
    {
        var baseDir = AppContext.BaseDirectory;
        var scrDir = Path.Combine(baseDir, RelativeScriptDirectory);

        return scrDir;
    }
}