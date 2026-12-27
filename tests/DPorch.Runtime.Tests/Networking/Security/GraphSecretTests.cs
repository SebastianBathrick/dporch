using DPorch.Runtime.Networking.Security;

namespace DPorch.Runtime.Tests.Networking.Security;

/// <summary>
///     Tests for GraphSecret generation and text conversion.
/// </summary>
public class GraphSecretTests
{
    #region Generate Tests

    [Fact]
    public void Generate_ReturnsSecretOfExpectedSize()
    {
        // Act
        var secret = GraphSecret.Generate();

        // Assert
        Assert.Equal(GraphSecret.SizeInBytes, secret.Length);
    }

    [Fact]
    public void Generate_CalledTwice_ReturnsDifferentSecrets()
    {
        // Act
        var first = GraphSecret.Generate();
        var second = GraphSecret.Generate();

        // Assert
        Assert.NotEqual(first, second);
    }

    #endregion

    #region ToText Tests

    [Fact]
    public void ToText_ThenTryParse_ReturnsOriginalSecret()
    {
        // Arrange
        var secret = GraphSecret.Generate();

        // Act
        var text = GraphSecret.ToText(secret);
        var isParsed = GraphSecret.TryParse(text, out var parsed);

        // Assert
        Assert.True(isParsed);
        Assert.Equal(secret, parsed);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(16)]
    [InlineData(33)]
    public void ToText_WithWrongSize_ThrowsArgumentException(int size)
    {
        // Act & Assert
        Assert.Throws<ArgumentException>(() => GraphSecret.ToText(new byte[size]));
    }

    #endregion

    #region TryParse Tests

    [Fact]
    public void TryParse_WithSurroundingWhitespace_Succeeds()
    {
        // Arrange
        var secret = GraphSecret.Generate();
        var text = $"  {GraphSecret.ToText(secret)}\r\n";

        // Act
        var isParsed = GraphSecret.TryParse(text, out var parsed);

        // Assert
        Assert.True(isParsed);
        Assert.Equal(secret, parsed);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not base64 !!!")]
    [InlineData("my-passphrase")]
    public void TryParse_WithInvalidText_ReturnsFalse(string? text)
    {
        // Act
        var isParsed = GraphSecret.TryParse(text, out var parsed);

        // Assert
        Assert.False(isParsed);
        Assert.Empty(parsed);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void TryParse_WithValidBase64OfWrongSize_ReturnsFalse(int size)
    {
        // Arrange
        var text = Convert.ToBase64String(new byte[size]);

        // Act
        var isParsed = GraphSecret.TryParse(text, out var parsed);

        // Assert
        Assert.False(isParsed);
        Assert.Empty(parsed);
    }

    #endregion
}
