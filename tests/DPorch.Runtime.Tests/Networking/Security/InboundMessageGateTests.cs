using System.Security.Cryptography;
using System.Text;
using DPorch.Logging;
using DPorch.Runtime.Networking;
using DPorch.Runtime.Networking.Security;
using DPorch.Runtime.Tests.TestHelpers;

namespace DPorch.Runtime.Tests.Networking.Security;

/// <summary>
///     Tests for InboundMessageGate, which decides which received messages reach a pipeline's input queues.
/// </summary>
public class InboundMessageGateTests
{
    private static readonly byte[] Payload = Encoding.UTF8.GetBytes("pickled pipeline output");

    /// <summary>
    ///     A source pipeline as the receiver knows it after the handshake, plus the means to send as that source.
    /// </summary>
    private sealed class TestSource
    {
        public TestSource(string name, bool isEncrypted)
        {
            Guid = Guid.NewGuid();

            var key = isEncrypted ? RandomNumberGenerator.GetBytes(AesGcmMessageCipher.KeySizeInBytes) : null;

            Request = new HandshakeRequest(new InputSourcePipelineInfo(name, Guid), key);
            Protector = new OutboundMessageProtector(Guid, MessageCipherFactory.Create(key));
        }

        public Guid Guid { get; }
        public HandshakeRequest Request { get; }
        public OutboundMessageProtector Protector { get; }

        public List<byte[]> NextMessage(byte[] payload)
        {
            return [Guid.ToByteArray(), Protector.Protect(payload)];
        }
    }

    #region Accept Tests

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TryAccept_MessageFromKnownSource_ReturnsSourceAndPayload(bool isEncrypted)
    {
        // Arrange
        var source = new TestSource("pipeline_a", isEncrypted);
        using var gate = new InboundMessageGate([source.Request], NullLogger.Instance);

        // Act
        var isAccepted = gate.TryAccept(source.NextMessage(Payload), out var guid, out var payload);

        // Assert
        Assert.True(isAccepted);
        Assert.Equal(source.Guid, guid);
        Assert.Equal(Payload, payload);
        Assert.Equal(0UL, gate.DroppedCount);
    }

    [Fact]
    public void TryAccept_MessagesFromSeveralSources_UsesEachSourcesOwnKeyAndSequence()
    {
        // Arrange
        var sourceA = new TestSource("pipeline_a", true);
        var sourceB = new TestSource("pipeline_b", true);
        using var gate = new InboundMessageGate([sourceA.Request, sourceB.Request], NullLogger.Instance);

        // Act & Assert - interleaved messages each start their own sequence at zero
        for (var i = 0; i < 10; i++)
        {
            Assert.True(gate.TryAccept(sourceA.NextMessage(Payload), out var guidA, out _));
            Assert.True(gate.TryAccept(sourceB.NextMessage(Payload), out var guidB, out _));
            Assert.Equal(sourceA.Guid, guidA);
            Assert.Equal(sourceB.Guid, guidB);
        }

        Assert.Equal(0UL, gate.DroppedCount);
    }

    [Fact]
    public void TryAccept_AfterMissedMessages_AcceptsAndLogsWarning()
    {
        // Arrange
        var source = new TestSource("pipeline_a", true);
        var log = new CapturingLogger();
        using var gate = new InboundMessageGate([source.Request], log);
        gate.TryAccept(source.NextMessage(Payload), out _, out _);
        source.NextMessage(Payload); // lost on the way

        // Act
        var isAccepted = gate.TryAccept(source.NextMessage(Payload), out _, out var payload);

        // Assert
        Assert.True(isAccepted);
        Assert.Equal(Payload, payload);
        Assert.Equal(0UL, gate.DroppedCount);
        Assert.Contains(log.GetMessages(LogLevel.Warning), m => m.Contains("Missed"));
    }

    #endregion

    #region Drop Tests

    [Fact]
    public void TryAccept_MessageFromUnknownSender_IsDroppedWithoutThrowing()
    {
        // Arrange - the sender never completed the handshake with this pipeline
        var known = new TestSource("pipeline_a", true);
        var stranger = new TestSource("pipeline_a", true);
        var log = new CapturingLogger();
        using var gate = new InboundMessageGate([known.Request], log);

        // Act
        var isAccepted = gate.TryAccept(stranger.NextMessage(Payload), out var guid, out var payload);

        // Assert
        Assert.False(isAccepted);
        Assert.Equal(Guid.Empty, guid);
        Assert.Empty(payload);
        Assert.Equal(1UL, gate.DroppedCount);
        Assert.Single(log.GetMessages(LogLevel.Warning));
    }

    [Fact]
    public void TryAccept_ForgedMessageUnderKnownGuid_IsDropped()
    {
        // Arrange - the GUID travels in the clear, so an attacker can copy it but not the session key
        var source = new TestSource("pipeline_a", true);
        var forger = new OutboundMessageProtector(source.Guid,
            MessageCipherFactory.Create(RandomNumberGenerator.GetBytes(AesGcmMessageCipher.KeySizeInBytes)));
        using var gate = new InboundMessageGate([source.Request], NullLogger.Instance);

        // Act
        var isAccepted = gate.TryAccept([source.Guid.ToByteArray(), forger.Protect(Payload)], out _, out _);

        // Assert
        Assert.False(isAccepted);
        Assert.Equal(1UL, gate.DroppedCount);
    }

    [Fact]
    public void TryAccept_PlaintextMessageUnderKnownGuidOfEncryptedSource_IsDropped()
    {
        // Arrange
        var source = new TestSource("pipeline_a", true);
        var plaintextSender = new OutboundMessageProtector(source.Guid, MessageCipherFactory.Create(null));
        using var gate = new InboundMessageGate([source.Request], NullLogger.Instance);

        // Act
        var isAccepted = gate.TryAccept([source.Guid.ToByteArray(), plaintextSender.Protect(Payload)], out _,
            out _);

        // Assert
        Assert.False(isAccepted);
    }

    [Fact]
    public void TryAccept_SameMessageTwice_DropsTheSecond()
    {
        // Arrange
        var source = new TestSource("pipeline_a", true);
        using var gate = new InboundMessageGate([source.Request], NullLogger.Instance);
        var message = source.NextMessage(Payload);
        gate.TryAccept(message, out _, out _);

        // Act
        var isAccepted = gate.TryAccept(message, out _, out _);

        // Assert
        Assert.False(isAccepted);
        Assert.Equal(1UL, gate.DroppedCount);
    }

    [Fact]
    public void TryAccept_DroppedMessage_DoesNotBlockLaterGenuineMessages()
    {
        // Arrange
        var source = new TestSource("pipeline_a", true);
        using var gate = new InboundMessageGate([source.Request], NullLogger.Instance);
        gate.TryAccept([source.Guid.ToByteArray(), new byte[64]], out _, out _);

        // Act
        var isAccepted = gate.TryAccept(source.NextMessage(Payload), out _, out var payload);

        // Assert
        Assert.True(isAccepted);
        Assert.Equal(Payload, payload);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(3)]
    public void TryAccept_WrongNumberOfFrames_IsDropped(int frameCount)
    {
        // Arrange
        var source = new TestSource("pipeline_a", true);
        using var gate = new InboundMessageGate([source.Request], NullLogger.Instance);
        var frames = Enumerable.Range(0, frameCount).Select(_ => source.Guid.ToByteArray()).ToList();

        // Act
        var isAccepted = gate.TryAccept(frames, out _, out _);

        // Assert
        Assert.False(isAccepted);
        Assert.Equal(1UL, gate.DroppedCount);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(17)]
    public void TryAccept_GuidFrameOfWrongSize_IsDropped(int guidFrameSize)
    {
        // Arrange
        var source = new TestSource("pipeline_a", true);
        using var gate = new InboundMessageGate([source.Request], NullLogger.Instance);

        // Act
        var isAccepted = gate.TryAccept([new byte[guidFrameSize], source.Protector.Protect(Payload)], out _,
            out _);

        // Assert
        Assert.False(isAccepted);
    }

    [Fact]
    public void TryAccept_ManyDroppedMessages_LogsOnlyOccasionalWarnings()
    {
        // Arrange
        var source = new TestSource("pipeline_a", true);
        var log = new CapturingLogger();
        using var gate = new InboundMessageGate([source.Request], log);
        List<byte[]> garbage = [Guid.NewGuid().ToByteArray(), new byte[32]];

        // Act
        for (var i = 0; i < 2500; i++)
            gate.TryAccept(garbage, out _, out _);

        // Assert - the 1st, 1000th and 2000th drops are warnings; the rest are trace entries
        Assert.Equal(2500UL, gate.DroppedCount);
        Assert.Equal(3, log.GetMessages(LogLevel.Warning).Count);
    }

    #endregion
}
