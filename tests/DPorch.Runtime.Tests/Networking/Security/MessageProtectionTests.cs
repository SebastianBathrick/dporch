using System.Security.Cryptography;
using System.Text;
using DPorch.Runtime.Networking.Security;

namespace DPorch.Runtime.Tests.Networking.Security;

/// <summary>
///     Tests for OutboundMessageProtector and InboundMessageVerifier working together, the way a sending and a
///     receiving pipeline use them.
/// </summary>
public class MessageProtectionTests
{
    private static readonly byte[] Payload = Encoding.UTF8.GetBytes("pickled pipeline output");

    private static byte[] NewKey()
    {
        return RandomNumberGenerator.GetBytes(AesGcmMessageCipher.KeySizeInBytes);
    }

    private static OutboundMessageProtector NewProtector(Guid guid, byte[]? sessionKey)
    {
        return new OutboundMessageProtector(guid, MessageCipherFactory.Create(sessionKey));
    }

    private static InboundMessageVerifier NewVerifier(Guid guid, byte[]? sessionKey)
    {
        return new InboundMessageVerifier(guid, MessageCipherFactory.Create(sessionKey));
    }

    #region Round Trip Tests

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ProtectThenVerify_ReturnsOriginalPayload(bool isEncrypted)
    {
        // Arrange
        var guid = Guid.NewGuid();
        var key = isEncrypted ? NewKey() : null;
        using var protector = NewProtector(guid, key);
        using var verifier = NewVerifier(guid, key);

        // Act
        var frame = protector.Protect(Payload);
        var result = verifier.Verify(frame, out var payload, out var missedCount);

        // Assert
        Assert.Equal(InboundMessageResult.Accepted, result);
        Assert.Equal(Payload, payload);
        Assert.Equal(0UL, missedCount);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ProtectThenVerify_ManyMessagesInOrder_AreAllAccepted(bool isEncrypted)
    {
        // Arrange
        var guid = Guid.NewGuid();
        var key = isEncrypted ? NewKey() : null;
        using var protector = NewProtector(guid, key);
        using var verifier = NewVerifier(guid, key);

        // Act & Assert
        for (var i = 0; i < 200; i++)
        {
            var expected = Encoding.UTF8.GetBytes($"message {i}");
            var result = verifier.Verify(protector.Protect(expected), out var payload, out _);

            Assert.Equal(InboundMessageResult.Accepted, result);
            Assert.Equal(expected, payload);
        }
    }

    [Fact]
    public void Protect_NumbersMessagesFromZero()
    {
        // Arrange
        using var protector = NewProtector(Guid.NewGuid(), NewKey());

        // Act & Assert
        for (ulong expected = 0; expected < 5; expected++)
        {
            MessageEnvelope.TryRead(protector.Protect(Payload), out var version, out var counter, out _);

            Assert.Equal(AesGcmMessageCipher.CipherVersion, version);
            Assert.Equal(expected, counter);
        }
    }

    [Fact]
    public void Protect_Encrypted_DoesNotExposePayload()
    {
        // Arrange
        using var protector = NewProtector(Guid.NewGuid(), NewKey());

        // Act
        var frame = protector.Protect(Payload);

        // Assert
        Assert.False(frame.AsSpan().IndexOf(Payload) >= 0);
    }

    [Fact]
    public void Protect_SamePayloadTwice_ProducesDifferentFrames()
    {
        // Arrange
        using var protector = NewProtector(Guid.NewGuid(), NewKey());

        // Act
        var first = protector.Protect(Payload);
        var second = protector.Protect(Payload);

        // Assert - identical outputs must not be recognisable on the network
        Assert.NotEqual(first[MessageEnvelope.HeaderSize..], second[MessageEnvelope.HeaderSize..]);
    }

    #endregion

    #region Rejection Tests

    [Fact]
    public void Verify_WithDifferentSessionKey_FailsAuthentication()
    {
        // Arrange
        var guid = Guid.NewGuid();
        using var protector = NewProtector(guid, NewKey());
        using var verifier = NewVerifier(guid, NewKey());

        // Act
        var result = verifier.Verify(protector.Protect(Payload), out var payload, out _);

        // Assert
        Assert.Equal(InboundMessageResult.DroppedAuthenticationFailed, result);
        Assert.Empty(payload);
    }

    [Fact]
    public void Verify_MessageSealedForAnotherSenderGuid_FailsAuthentication()
    {
        // Arrange - same key, but the frame is presented under a different sender's GUID
        var key = NewKey();
        using var protector = NewProtector(Guid.NewGuid(), key);
        using var verifier = NewVerifier(Guid.NewGuid(), key);

        // Act
        var result = verifier.Verify(protector.Protect(Payload), out _, out _);

        // Assert
        Assert.Equal(InboundMessageResult.DroppedAuthenticationFailed, result);
    }

    [Fact]
    public void Verify_TamperedBody_FailsAuthentication()
    {
        // Arrange
        var guid = Guid.NewGuid();
        var key = NewKey();
        using var protector = NewProtector(guid, key);
        using var verifier = NewVerifier(guid, key);
        var frame = protector.Protect(Payload);
        frame[MessageEnvelope.HeaderSize] ^= 0x01;

        // Act
        var result = verifier.Verify(frame, out _, out _);

        // Assert
        Assert.Equal(InboundMessageResult.DroppedAuthenticationFailed, result);
    }

    [Fact]
    public void Verify_TamperedCounter_FailsAuthentication()
    {
        // Arrange
        var guid = Guid.NewGuid();
        var key = NewKey();
        using var protector = NewProtector(guid, key);
        using var verifier = NewVerifier(guid, key);
        var frame = protector.Protect(Payload);
        frame[MessageEnvelope.HeaderSize - 1] ^= 0x01;

        // Act
        var result = verifier.Verify(frame, out _, out _);

        // Assert - the counter is the nonce, so changing it breaks authentication
        Assert.Equal(InboundMessageResult.DroppedAuthenticationFailed, result);
    }

    [Fact]
    public void Verify_PlaintextMessageByEncryptedVerifier_IsDroppedAsWrongVersion()
    {
        // Arrange - an attacker sends an unencrypted message to a pipeline that uses a graph secret
        var guid = Guid.NewGuid();
        using var protector = NewProtector(guid, null);
        using var verifier = NewVerifier(guid, NewKey());

        // Act
        var result = verifier.Verify(protector.Protect(Payload), out var payload, out _);

        // Assert
        Assert.Equal(InboundMessageResult.DroppedWrongVersion, result);
        Assert.Empty(payload);
    }

    [Fact]
    public void Verify_EncryptedMessageByPlaintextVerifier_IsDroppedAsWrongVersion()
    {
        // Arrange
        var guid = Guid.NewGuid();
        using var protector = NewProtector(guid, NewKey());
        using var verifier = NewVerifier(guid, null);

        // Act
        var result = verifier.Verify(protector.Protect(Payload), out _, out _);

        // Assert
        Assert.Equal(InboundMessageResult.DroppedWrongVersion, result);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(8)]
    public void Verify_FrameShorterThanHeader_IsDroppedAsMalformed(int size)
    {
        // Arrange
        using var verifier = NewVerifier(Guid.NewGuid(), NewKey());

        // Act
        var result = verifier.Verify(new byte[size], out _, out _);

        // Assert
        Assert.Equal(InboundMessageResult.DroppedMalformed, result);
    }

    #endregion

    #region Sequence Tests

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Verify_SameFrameTwice_DropsSecondAsReplay(bool isEncrypted)
    {
        // Arrange
        var guid = Guid.NewGuid();
        var key = isEncrypted ? NewKey() : null;
        using var protector = NewProtector(guid, key);
        using var verifier = NewVerifier(guid, key);
        var frame = protector.Protect(Payload);
        verifier.Verify(frame, out _, out _);

        // Act
        var result = verifier.Verify(frame, out var payload, out _);

        // Assert
        Assert.Equal(InboundMessageResult.DroppedReplay, result);
        Assert.Empty(payload);
    }

    [Fact]
    public void Verify_AfterLostMessages_AcceptsAndReportsHowManyWereMissed()
    {
        // Arrange - messages 1 and 2 never reach the receiver
        var guid = Guid.NewGuid();
        var key = NewKey();
        using var protector = NewProtector(guid, key);
        using var verifier = NewVerifier(guid, key);
        verifier.Verify(protector.Protect(Payload), out _, out _);
        protector.Protect(Payload);
        protector.Protect(Payload);

        // Act
        var result = verifier.Verify(protector.Protect(Payload), out var payload, out var missedCount);

        // Assert
        Assert.Equal(InboundMessageResult.AcceptedAfterGap, result);
        Assert.Equal(Payload, payload);
        Assert.Equal(2UL, missedCount);
    }

    [Fact]
    public void Verify_ForgedFrameWithHighCounter_DoesNotDisturbSequence()
    {
        // Arrange
        var guid = Guid.NewGuid();
        var key = NewKey();
        using var protector = NewProtector(guid, key);
        using var verifier = NewVerifier(guid, key);

        var forged = new byte[MessageEnvelope.HeaderSize + 32];
        MessageEnvelope.WriteHeader(forged, AesGcmMessageCipher.CipherVersion, 1_000_000);

        // Act
        var forgedResult = verifier.Verify(forged, out _, out _);
        var genuineResult = verifier.Verify(protector.Protect(Payload), out _, out var missedCount);

        // Assert - only authenticated counters move the expected position
        Assert.Equal(InboundMessageResult.DroppedAuthenticationFailed, forgedResult);
        Assert.Equal(InboundMessageResult.Accepted, genuineResult);
        Assert.Equal(0UL, missedCount);
    }

    #endregion
}
