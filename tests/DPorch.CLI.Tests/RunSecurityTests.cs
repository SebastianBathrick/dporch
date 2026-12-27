using DPorch.CLI.Preferences;
using DPorch.Runtime.Networking.Security;

namespace DPorch.CLI.Tests;

/// <summary>
///     Tests for RunSecurity, which decides whether a pipeline may run and with which graph secret.
/// </summary>
public class RunSecurityTests
{
    private static PipelineConfig NewConfig(int sourceCount, params string[] targets)
    {
        return new PipelineConfig
        {
            Name = "pipeline_a",
            Scripts = ["script.py"],
            SourcePipelineCount = sourceCount,
            TargetPipelineNames = targets
        };
    }

    private static UserPreferences NewPreferences(string graphSecret)
    {
        return new UserPreferences { GraphSecret = graphSecret };
    }

    #region IsNetworked Tests

    [Theory]
    [InlineData(0, new string[] { }, false)]
    [InlineData(1, new string[] { }, true)]
    [InlineData(0, new[] { "pipeline_b" }, true)]
    [InlineData(2, new[] { "pipeline_b", "pipeline_c" }, true)]
    public void IsNetworked_ReflectsSourcesAndTargets(int sourceCount, string[] targets, bool expected)
    {
        // Act
        var isNetworked = RunSecurity.IsNetworked(NewConfig(sourceCount, targets));

        // Assert
        Assert.Equal(expected, isNetworked);
    }

    #endregion

    #region TryResolveGraphSecret Tests

    [Theory]
    [InlineData(1, new string[] { })]
    [InlineData(0, new[] { "pipeline_b" })]
    public void TryResolveGraphSecret_NetworkedWithSecret_ReturnsSecret(int sourceCount, string[] targets)
    {
        // Arrange
        var secret = GraphSecret.Generate();
        var prefs = NewPreferences(GraphSecret.ToText(secret));

        // Act
        var isResolved = RunSecurity.TryResolveGraphSecret(NewConfig(sourceCount, targets), prefs, false,
            out var graphSecret, out var errorMsg);

        // Assert
        Assert.True(isResolved);
        Assert.Equal(secret, graphSecret);
        Assert.Empty(errorMsg);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void TryResolveGraphSecret_NetworkedWithoutSecret_FailsAndExplainsHowToFixIt(string storedSecret)
    {
        // Act
        var isResolved = RunSecurity.TryResolveGraphSecret(NewConfig(1), NewPreferences(storedSecret), false,
            out var graphSecret, out var errorMsg);

        // Assert - refusing is the default; running unprotected has to be asked for
        Assert.False(isResolved);
        Assert.Null(graphSecret);
        Assert.Contains("prefs -g", errorMsg);
        Assert.Contains("--insecure", errorMsg);
    }

    [Theory]
    [InlineData("not a secret")]
    [InlineData("c2hvcnQ=")] // valid Base64, wrong size
    public void TryResolveGraphSecret_NetworkedWithInvalidStoredSecret_Fails(string storedSecret)
    {
        // Act
        var isResolved = RunSecurity.TryResolveGraphSecret(NewConfig(0, "pipeline_b"),
            NewPreferences(storedSecret), false, out var graphSecret, out var errorMsg);

        // Assert - a damaged secret must not silently fall back to running unprotected
        Assert.False(isResolved);
        Assert.Null(graphSecret);
        Assert.Contains("not valid", errorMsg);
    }

    [Fact]
    public void TryResolveGraphSecret_NetworkedInsecureWithoutSecret_AllowsRunningUnprotected()
    {
        // Act
        var isResolved = RunSecurity.TryResolveGraphSecret(NewConfig(1, "pipeline_b"), NewPreferences(""), true,
            out var graphSecret, out var errorMsg);

        // Assert
        Assert.True(isResolved);
        Assert.Null(graphSecret);
        Assert.Empty(errorMsg);
    }

    [Fact]
    public void TryResolveGraphSecret_NetworkedInsecureWithSecret_IgnoresStoredSecret()
    {
        // Arrange
        var prefs = NewPreferences(GraphSecret.ToText(GraphSecret.Generate()));

        // Act
        var isResolved = RunSecurity.TryResolveGraphSecret(NewConfig(1), prefs, true, out var graphSecret, out _);

        // Assert - the explicit flag wins so the pipeline can join a graph that runs unprotected
        Assert.True(isResolved);
        Assert.Null(graphSecret);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not a secret")]
    public void TryResolveGraphSecret_LocalOnlyPipeline_NeedsNoSecret(string storedSecret)
    {
        // Act
        var isResolved = RunSecurity.TryResolveGraphSecret(NewConfig(0), NewPreferences(storedSecret), false,
            out var graphSecret, out var errorMsg);

        // Assert - nothing leaves the machine, so there is nothing to protect
        Assert.True(isResolved);
        Assert.Null(graphSecret);
        Assert.Empty(errorMsg);
    }

    #endregion
}
