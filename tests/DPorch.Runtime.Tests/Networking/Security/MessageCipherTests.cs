using System.Security.Cryptography;
using System.Text;
using DPorch.Runtime.Networking.Security;

namespace DPorch.Runtime.Tests.Networking.Security;

/// <summary>
///     Tests for the AES-GCM and plaintext message ciphers and the factory that selects between them.
/// </summary>
public class MessageCipherTests
{
    private static readonly byte[] AssociatedData = Encoding.UTF8.GetBytes("header");

    private static byte[] NewKey()
    {
        return RandomNumberGenerator.GetBytes(AesGcmMessageCipher.KeySizeInBytes);
    }

    private static byte[] Seal(IMessageCipher cipher, ulong counter, byte[] plaintext, byte[] associatedData)
    {
        var sealedBody = new byte[cipher.GetSealedSize(plaintext.Length)];
        cipher.Seal(counter, plaintext, associatedData, sealedBody);

        return sealedBody;
    }

    #region AesGcmMessageCipher Tests

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(1024)]
    [InlineData(100_000)]
    public void AesGcm_SealThenOpen_ReturnsOriginalPlaintext(int size)
    {
        // Arrange
        var key = NewKey();
        using var sender = new AesGcmMessageCipher(key);
        using var receiver = new AesGcmMessageCipher(key);
        var plaintext = RandomNumberGenerator.GetBytes(size);

        // Act
        var sealedBody = Seal(sender, 7, plaintext, AssociatedData);
        var isOpened = receiver.TryOpen(7, sealedBody, AssociatedData, out var opened);

        // Assert
        Assert.True(isOpened);
        Assert.Equal(plaintext, opened);
    }

    [Fact]
    public void AesGcm_Seal_DoesNotContainPlaintext()
    {
        // Arrange
        using var cipher = new AesGcmMessageCipher(NewKey());
        var plaintext = Encoding.UTF8.GetBytes("a recognisable pipeline payload");

        // Act
        var sealedBody = Seal(cipher, 0, plaintext, AssociatedData);

        // Assert
        Assert.Equal(plaintext.Length + AesGcmMessageCipher.TagSizeInBytes, sealedBody.Length);
        Assert.False(sealedBody.AsSpan().IndexOf(plaintext) >= 0);
    }

    [Fact]
    public void AesGcm_SameMessageWithDifferentCounters_ProducesDifferentBodies()
    {
        // Arrange
        using var cipher = new AesGcmMessageCipher(NewKey());
        var plaintext = Encoding.UTF8.GetBytes("same payload");

        // Act
        var first = Seal(cipher, 0, plaintext, AssociatedData);
        var second = Seal(cipher, 1, plaintext, AssociatedData);

        // Assert
        Assert.NotEqual(first, second);
    }

    [Fact]
    public void AesGcm_OpenWithDifferentKey_Fails()
    {
        // Arrange
        using var sender = new AesGcmMessageCipher(NewKey());
        using var receiver = new AesGcmMessageCipher(NewKey());
        var sealedBody = Seal(sender, 0, Encoding.UTF8.GetBytes("payload"), AssociatedData);

        // Act
        var isOpened = receiver.TryOpen(0, sealedBody, AssociatedData, out var opened);

        // Assert
        Assert.False(isOpened);
        Assert.Empty(opened);
    }

    [Fact]
    public void AesGcm_OpenWithDifferentCounter_Fails()
    {
        // Arrange
        using var cipher = new AesGcmMessageCipher(NewKey());
        var sealedBody = Seal(cipher, 5, Encoding.UTF8.GetBytes("payload"), AssociatedData);

        // Act
        var isOpened = cipher.TryOpen(6, sealedBody, AssociatedData, out _);

        // Assert
        Assert.False(isOpened);
    }

    [Fact]
    public void AesGcm_OpenWithDifferentAssociatedData_Fails()
    {
        // Arrange
        using var cipher = new AesGcmMessageCipher(NewKey());
        var sealedBody = Seal(cipher, 0, Encoding.UTF8.GetBytes("payload"), AssociatedData);

        // Act
        var isOpened = cipher.TryOpen(0, sealedBody, Encoding.UTF8.GetBytes("other"), out _);

        // Assert
        Assert.False(isOpened);
    }

    [Theory]
    [InlineData(0)] // first ciphertext byte
    [InlineData(-1)] // last tag byte
    public void AesGcm_OpenTamperedBody_Fails(int tamperIndex)
    {
        // Arrange
        using var cipher = new AesGcmMessageCipher(NewKey());
        var sealedBody = Seal(cipher, 0, Encoding.UTF8.GetBytes("payload"), AssociatedData);
        var index = tamperIndex < 0 ? sealedBody.Length + tamperIndex : tamperIndex;
        sealedBody[index] ^= 0x01;

        // Act
        var isOpened = cipher.TryOpen(0, sealedBody, AssociatedData, out _);

        // Assert
        Assert.False(isOpened);
    }

    [Fact]
    public void AesGcm_OpenBodyShorterThanTag_Fails()
    {
        // Arrange
        using var cipher = new AesGcmMessageCipher(NewKey());

        // Act
        var isOpened = cipher.TryOpen(0, new byte[AesGcmMessageCipher.TagSizeInBytes - 1], AssociatedData, out _);

        // Assert
        Assert.False(isOpened);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    public void AesGcm_ConstructorWithWrongKeySize_ThrowsArgumentException(int keySize)
    {
        // Act & Assert
        Assert.Throws<ArgumentException>(() => new AesGcmMessageCipher(new byte[keySize]));
    }

    [Fact]
    public void AesGcm_SealWithWrongDestinationSize_ThrowsArgumentException()
    {
        // Arrange
        using var cipher = new AesGcmMessageCipher(NewKey());
        var plaintext = new byte[10];

        // Act & Assert
        Assert.Throws<ArgumentException>(() => cipher.Seal(0, plaintext, AssociatedData, new byte[10]));
    }

    #endregion

    #region PlaintextMessageCipher Tests

    [Fact]
    public void Plaintext_SealThenOpen_ReturnsOriginalPlaintext()
    {
        // Arrange
        using var cipher = new PlaintextMessageCipher();
        var plaintext = Encoding.UTF8.GetBytes("payload");

        // Act
        var sealedBody = Seal(cipher, 3, plaintext, AssociatedData);
        var isOpened = cipher.TryOpen(3, sealedBody, AssociatedData, out var opened);

        // Assert
        Assert.True(isOpened);
        Assert.Equal(plaintext, sealedBody);
        Assert.Equal(plaintext, opened);
    }

    [Fact]
    public void Plaintext_Open_ReturnsCopyOfBody()
    {
        // Arrange
        using var cipher = new PlaintextMessageCipher();
        var body = Encoding.UTF8.GetBytes("payload");

        // Act
        cipher.TryOpen(0, body, AssociatedData, out var opened);
        body[0] ^= 0xFF;

        // Assert - later changes to the receive buffer must not reach the queued message
        Assert.NotEqual(body, opened);
    }

    #endregion

    #region MessageCipherFactory Tests

    [Fact]
    public void Factory_WithSessionKey_CreatesEncryptingCipher()
    {
        // Act
        using var cipher = MessageCipherFactory.Create(NewKey());

        // Assert
        Assert.IsType<AesGcmMessageCipher>(cipher);
        Assert.Equal(AesGcmMessageCipher.CipherVersion, cipher.Version);
    }

    [Fact]
    public void Factory_WithoutSessionKey_CreatesPlaintextCipher()
    {
        // Act
        using var cipher = MessageCipherFactory.Create(null);

        // Assert
        Assert.IsType<PlaintextMessageCipher>(cipher);
        Assert.Equal(PlaintextMessageCipher.CipherVersion, cipher.Version);
    }

    [Fact]
    public void Factory_CipherVersions_AreDifferent()
    {
        // Assert - the version is what lets a receiver refuse the other mode's messages
        Assert.NotEqual(PlaintextMessageCipher.CipherVersion, AesGcmMessageCipher.CipherVersion);
    }

    #endregion
}
