using DPorch.CLI.Preferences;
using DPorch.Runtime.Networking.Security;

namespace DPorch.CLI.Tests;

/// <summary>
///     Tests for how PreferencesManager stores and reloads the graph secret.
/// </summary>
public sealed class PreferencesManagerTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"dporch-cli-tests-{Guid.NewGuid():N}");

    private string PrefsFilePath => Path.Combine(_tempDir, "settings.json");

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, true);
    }

    [Fact]
    public void SavePreferences_WithGraphSecret_ReloadsSameSecret()
    {
        // Arrange
        var secretText = GraphSecret.ToText(GraphSecret.Generate());
        var prefs = new UserPreferences { GraphSecret = secretText, DiscoveryPort = 6000 };

        // Act
        new PreferencesManager(PrefsFilePath).SavePreferences(prefs);
        var reloaded = new PreferencesManager(PrefsFilePath).LoadPreferences();

        // Assert
        Assert.Equal(secretText, reloaded.GraphSecret);
        Assert.Equal(6000, reloaded.DiscoveryPort);
        Assert.True(GraphSecret.TryParse(reloaded.GraphSecret, out _));
    }

    [Fact]
    public void SavePreferences_WritesGraphSecretUnderSnakeCaseKey()
    {
        // Arrange
        var secretText = GraphSecret.ToText(GraphSecret.Generate());

        // Act
        new PreferencesManager(PrefsFilePath).SavePreferences(new UserPreferences { GraphSecret = secretText });
        var json = File.ReadAllText(PrefsFilePath);

        // Assert
        Assert.Contains("\"graph_secret\"", json);
    }

    [Fact]
    public void LoadPreferences_FileWrittenBeforeGraphSecretsExisted_HasNoSecret()
    {
        // Arrange - a preferences file from an earlier version of DPorch
        Directory.CreateDirectory(_tempDir);
        File.WriteAllText(PrefsFilePath,
            """
            {
              "python_dll_path": "C:\\Python311\\python311.dll",
              "input_net_interface": "Wi-Fi",
              "output_net_interfaces": ["Wi-Fi"],
              "discovery_port": 5557
            }
            """);

        // Act
        var prefs = new PreferencesManager(PrefsFilePath).LoadPreferences();

        // Assert - existing settings survive and the missing secret is reported as not set
        Assert.Equal("Wi-Fi", prefs.InputNetInterface);
        Assert.Equal(5557, prefs.DiscoveryPort);
        Assert.Equal(string.Empty, prefs.GraphSecret);
    }

    [Fact]
    public void GetOrCreatePreferences_WithoutFile_HasNoSecret()
    {
        // Act
        var prefs = new PreferencesManager(PrefsFilePath).GetOrCreatePreferences();

        // Assert - a secret is never created implicitly
        Assert.Equal(string.Empty, prefs.GraphSecret);
    }
}
