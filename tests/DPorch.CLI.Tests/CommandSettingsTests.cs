using DPorch.CLI.Commands;
using DPorch.CLI.Commands.Settings;

namespace DPorch.CLI.Tests;

/// <summary>
///     Tests for the command-line options added for graph secrets and unprotected runs.
/// </summary>
public class CommandSettingsTests
{
    #region PreferencesCommandSettings Tests

    [Fact]
    public void PreferencesSettings_GenerateAndEnterSecretTogether_IsRejected()
    {
        // Arrange
        var settings = new PreferencesCommandSettings { GenerateSecret = true, EnterSecret = true };

        // Act
        var result = settings.Validate();

        // Assert
        Assert.False(result.Successful);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public void PreferencesSettings_AtMostOneSecretOption_IsAccepted(bool generateSecret, bool enterSecret)
    {
        // Arrange
        var settings = new PreferencesCommandSettings { GenerateSecret = generateSecret, EnterSecret = enterSecret };

        // Act
        var result = settings.Validate();

        // Assert
        Assert.True(result.Successful);
    }

    #endregion

    #region RunCommand Child Process Argument Tests

    [Fact]
    public void GetChildProcessArguments_WithoutOptions_RunsConfigOnly()
    {
        // Arrange
        var settings = new RunCommandSettings { ConfigFilePaths = ["a.json", "b.json"] };

        // Act
        var arguments = RunCommand.GetChildProcessArguments("b.json", settings);

        // Assert
        Assert.Equal(["run", "b.json"], arguments);
    }

    [Fact]
    public void GetChildProcessArguments_WithInsecure_PassesFlagOn()
    {
        // Arrange
        var settings = new RunCommandSettings { ConfigFilePaths = ["a.json", "b.json"], Insecure = true };

        // Act
        var arguments = RunCommand.GetChildProcessArguments("b.json", settings);

        // Assert - otherwise only the first pipeline of the command would run unprotected and the rest would refuse
        Assert.Equal(["run", "b.json", "--insecure"], arguments);
    }

    [Fact]
    public void GetChildProcessArguments_WithLogLevel_PassesLevelOn()
    {
        // Arrange
        var settings = new RunCommandSettings { ConfigFilePaths = ["a.json", "b.json"], MinimumLogLevel = "debug" };

        // Act
        var arguments = RunCommand.GetChildProcessArguments("b.json", settings);

        // Assert
        Assert.Equal(["run", "b.json", "--log-level", "debug"], arguments);
    }

    [Fact]
    public void GetChildProcessArguments_WithAllOptions_PassesAllOn()
    {
        // Arrange
        var settings = new RunCommandSettings
        {
            ConfigFilePaths = ["a.json", "b.json"],
            Insecure = true,
            MinimumLogLevel = "trace"
        };

        // Act
        var arguments = RunCommand.GetChildProcessArguments("b.json", settings);

        // Assert
        Assert.Equal(["run", "b.json", "--insecure", "--log-level", "trace"], arguments);
    }

    #endregion
}
