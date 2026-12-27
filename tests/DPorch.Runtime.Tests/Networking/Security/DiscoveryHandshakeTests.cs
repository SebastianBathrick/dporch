using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using DPorch.Runtime.Networking;
using DPorch.Runtime.Networking.Security;
using DPorch.Runtime.Tests.TestHelpers;

namespace DPorch.Runtime.Tests.Networking.Security;

/// <summary>
///     Tests for the discovery handshake between a source pipeline (initiator) and a target pipeline (responder),
///     run over real TCP connections on the loopback address.
/// </summary>
public class DiscoveryHandshakeTests
{
    #region Test Setup

    private const string SourceName = "source_pipeline_name";
    private const string TargetName = "pipeline_b";
    private const int HelloFrame = 0;
    private const int ReplyFrame = 1;
    private const int RequestFrame = 2;
    private const int AckFrame = 3;

    private static readonly byte[] Acknowledgement = Encoding.UTF8.GetBytes("tcp://192.168.1.20:50123");
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(10);

    private static HandshakeRequest NewRequest(bool isSecure)
    {
        var key = isSecure ? RandomNumberGenerator.GetBytes(AesGcmMessageCipher.KeySizeInBytes) : null;

        return new HandshakeRequest(new InputSourcePipelineInfo(SourceName, Guid.NewGuid()), key);
    }

    /// <summary>
    ///     Starts both sides of a handshake. Each side closes its end of the connection when it finishes, as the
    ///     pipelines do, so a failure on one side is seen by the other straight away.
    /// </summary>
    private static (Task<byte[]> Initiator, Task<HandshakeRequest> Responder) StartHandshake(
        Stream initiatorStream,
        Stream responderStream,
        HandshakeRequest request,
        byte[]? initiatorSecret,
        byte[]? responderSecret,
        string targetName = TargetName,
        string responderName = TargetName)
    {
        var initiator = Task.Run(async () =>
        {
            try
            {
                return await DiscoveryHandshake.InitiateAsync(initiatorStream, request, targetName,
                    initiatorSecret, CancellationToken.None, TestTimeout);
            }
            finally
            {
                initiatorStream.Close();
            }
        });

        var responder = Task.Run(async () =>
        {
            try
            {
                return await DiscoveryHandshake.RespondAsync(responderStream, responderName, Acknowledgement,
                    responderSecret, CancellationToken.None, TestTimeout);
            }
            finally
            {
                responderStream.Close();
            }
        });

        return (initiator, responder);
    }

    /// <summary>
    ///     A handshake run through a relay that sits between the two pipelines like an attacker on the network: it
    ///     sees every frame and may change any of them.
    /// </summary>
    private sealed class RelayedHandshake : IDisposable
    {
        private readonly LoopbackConnection _initiatorSide;
        private readonly LoopbackConnection _responderSide;

        private RelayedHandshake(LoopbackConnection initiatorSide, LoopbackConnection responderSide)
        {
            _initiatorSide = initiatorSide;
            _responderSide = responderSide;
        }

        public Task<byte[]> Initiator { get; private set; } = null!;
        public Task<HandshakeRequest> Responder { get; private set; } = null!;

        /// <summary> The frames as the sending side wrote them, in order: hello, reply, request, ack. </summary>
        public Task<List<byte[]>> Frames { get; private set; } = null!;

        public static async Task<RelayedHandshake> StartAsync(HandshakeRequest request,
            byte[]? initiatorSecret,
            byte[]? responderSecret,
            Func<int, byte[], byte[]>? tamper = null,
            string targetName = TargetName)
        {
            var relayed = new RelayedHandshake(await LoopbackConnection.CreateAsync(),
                await LoopbackConnection.CreateAsync());

            (relayed.Initiator, relayed.Responder) = StartHandshake(relayed._initiatorSide.InitiatorStream,
                relayed._responderSide.ResponderStream, request, initiatorSecret, responderSecret, targetName);

            relayed.Frames = Task.Run(() => relayed.RelayAsync(tamper));

            return relayed;
        }

        private async Task<List<byte[]>> RelayAsync(Func<int, byte[], byte[]>? tamper)
        {
            var towardsInitiator = _initiatorSide.ResponderStream;
            var towardsResponder = _responderSide.InitiatorStream;
            var frames = new List<byte[]>();

            try
            {
                for (var i = 0; i <= AckFrame; i++)
                {
                    var isFromInitiator = i % 2 == 0;
                    var from = isFromInitiator ? towardsInitiator : towardsResponder;
                    var to = isFromInitiator ? towardsResponder : towardsInitiator;
                    var frame = await LoopbackConnection.ReadFrameAsync(from);

                    frames.Add(frame);
                    await LoopbackConnection.WriteFrameAsync(to, tamper?.Invoke(i, frame) ?? frame);
                }
            }
            catch (Exception ex) when (ex is IOException or EndOfStreamException or ObjectDisposedException)
            {
                // One side gave up and closed its connection
            }
            finally
            {
                towardsInitiator.Close();
                towardsResponder.Close();
            }

            return frames;
        }

        public void Dispose()
        {
            _initiatorSide.Dispose();
            _responderSide.Dispose();
        }
    }

    private static byte[] FlipLastByte(byte[] frame)
    {
        var tampered = frame.ToArray();
        tampered[^1] ^= 0x01;

        return tampered;
    }

    private static bool Contains(byte[] frame, byte[] value)
    {
        return frame.AsSpan().IndexOf(value) >= 0;
    }

    #endregion

    #region Success Tests

    [Fact]
    public async Task Handshake_WithSameSecret_ExchangesRequestAndAcknowledgement()
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();
        var secret = GraphSecret.Generate();
        var request = NewRequest(true);

        // Act
        var (initiator, responder) = StartHandshake(connection.InitiatorStream, connection.ResponderStream, request,
            secret, secret);
        var received = await responder;
        var acknowledgement = await initiator;

        // Assert
        Assert.Equal(Acknowledgement, acknowledgement);
        Assert.Equal(request.Source, received.Source);
        Assert.Equal(request.SessionKey, received.SessionKey);
    }

    [Fact]
    public async Task Handshake_WithoutSecret_ExchangesRequestAndAcknowledgement()
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();
        var request = NewRequest(false);

        // Act
        var (initiator, responder) = StartHandshake(connection.InitiatorStream, connection.ResponderStream, request,
            null, null);
        var received = await responder;
        var acknowledgement = await initiator;

        // Assert
        Assert.Equal(Acknowledgement, acknowledgement);
        Assert.Equal(request.Source, received.Source);
        Assert.Null(received.SessionKey);
    }

    [Fact]
    public async Task Handshake_WithSecret_HidesIdentitySessionKeyAndAddressFromTheNetwork()
    {
        // Arrange
        var secret = GraphSecret.Generate();
        var request = NewRequest(true);

        // Act
        using var relayed = await RelayedHandshake.StartAsync(request, secret, secret);
        await relayed.Initiator;
        await relayed.Responder;
        var frames = await relayed.Frames;

        // Assert
        Assert.Equal(4, frames.Count);
        Assert.False(Contains(frames[RequestFrame], Encoding.UTF8.GetBytes(SourceName)));
        Assert.False(Contains(frames[RequestFrame], request.SessionKey!));
        Assert.False(Contains(frames[RequestFrame],
            Encoding.UTF8.GetBytes(Convert.ToBase64String(request.SessionKey!))));
        Assert.False(Contains(frames[AckFrame], Acknowledgement));
        Assert.All(frames, frame => Assert.False(Contains(frame, secret)));
    }

    [Fact]
    public async Task Handshake_WithoutSecret_SendsRequestAndAddressInTheClear()
    {
        // Arrange
        var request = NewRequest(false);

        // Act
        using var relayed = await RelayedHandshake.StartAsync(request, null, null);
        await relayed.Initiator;
        await relayed.Responder;
        var frames = await relayed.Frames;

        // Assert - documents what running without a graph secret exposes
        Assert.True(Contains(frames[RequestFrame], Encoding.UTF8.GetBytes(SourceName)));
        Assert.True(Contains(frames[AckFrame], Acknowledgement));
    }

    [Fact]
    public async Task Handshake_RunTwiceWithSameInputs_UsesFreshKeysEachTime()
    {
        // Arrange
        var secret = GraphSecret.Generate();
        var request = NewRequest(true);

        // Act
        using var first = await RelayedHandshake.StartAsync(request, secret, secret);
        using var second = await RelayedHandshake.StartAsync(request, secret, secret);
        await Task.WhenAll(first.Initiator, second.Initiator);
        var firstFrames = await first.Frames;
        var secondFrames = await second.Frames;

        // Assert - ephemeral keys differ, so identical requests and replies look unrelated on the network
        Assert.NotEqual(firstFrames[HelloFrame], secondFrames[HelloFrame]);
        Assert.NotEqual(firstFrames[ReplyFrame], secondFrames[ReplyFrame]);
        Assert.NotEqual(firstFrames[RequestFrame], secondFrames[RequestFrame]);
        Assert.NotEqual(firstFrames[AckFrame], secondFrames[AckFrame]);
    }

    #endregion

    #region Authentication Tests

    [Fact]
    public async Task Handshake_WithDifferentSecrets_FailsOnBothSides()
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();

        // Act
        var (initiator, responder) = StartHandshake(connection.InitiatorStream, connection.ResponderStream,
            NewRequest(true), GraphSecret.Generate(), GraphSecret.Generate());

        // Assert
        var responderError = await Assert.ThrowsAsync<HandshakeException>(() => responder);
        var initiatorError = await Assert.ThrowsAsync<HandshakeException>(() => initiator);
        Assert.Contains("graph secrets do not match", responderError.Message);

        // The responder hangs up without an answer, and the initiator still has to tell the user what to check
        Assert.Contains("graph secrets most likely do not match", initiatorError.Message);
    }

    [Fact]
    public async Task Handshake_SecureInitiatorAndInsecureResponder_FailsOnBothSides()
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();

        // Act
        var (initiator, responder) = StartHandshake(connection.InitiatorStream, connection.ResponderStream,
            NewRequest(true), GraphSecret.Generate(), null);

        // Assert
        var initiatorError = await Assert.ThrowsAsync<HandshakeException>(() => initiator);
        var responderError = await Assert.ThrowsAsync<HandshakeException>(() => responder);
        Assert.Contains("target pipeline is running without a graph secret", initiatorError.Message);
        Assert.Contains("source pipeline requires a graph secret", responderError.Message);
    }

    [Fact]
    public async Task Handshake_InsecureInitiatorAndSecureResponder_FailsOnBothSides()
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();

        // Act
        var (initiator, responder) = StartHandshake(connection.InitiatorStream, connection.ResponderStream,
            NewRequest(false), null, GraphSecret.Generate());

        // Assert
        var initiatorError = await Assert.ThrowsAsync<HandshakeException>(() => initiator);
        var responderError = await Assert.ThrowsAsync<HandshakeException>(() => responder);
        Assert.Contains("target pipeline requires a graph secret", initiatorError.Message);
        Assert.Contains("source pipeline is running without a graph secret", responderError.Message);
    }

    [Fact]
    public async Task Handshake_MeantForAnotherPipeline_IsRefusedByResponder()
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();
        var secret = GraphSecret.Generate();

        // Act
        var (initiator, responder) = StartHandshake(connection.InitiatorStream, connection.ResponderStream,
            NewRequest(true), secret, secret, "pipeline_x");

        // Assert
        var responderError = await Assert.ThrowsAsync<HandshakeException>(() => responder);
        await Assert.ThrowsAsync<HandshakeException>(() => initiator);
        Assert.Contains("pipeline_x", responderError.Message);
    }

    [Fact]
    public async Task Handshake_RelayedToAnotherPipelineWithNameRewritten_FailsAuthentication()
    {
        // Arrange - an attacker redirects a handshake meant for pipeline_x to pipeline_b and fixes up the name
        var secret = GraphSecret.Generate();
        var meantFor = Encoding.UTF8.GetBytes("pipeline_x");
        var redirectedTo = Encoding.UTF8.GetBytes(TargetName);

        byte[] RewriteTargetName(int index, byte[] frame)
        {
            if (index != HelloFrame)
                return frame;

            var rewritten = frame.ToArray();
            redirectedTo.CopyTo(rewritten, rewritten.AsSpan().IndexOf(meantFor));

            return rewritten;
        }

        // Act
        using var relayed = await RelayedHandshake.StartAsync(NewRequest(true), secret, secret, RewriteTargetName,
            "pipeline_x");

        // Assert - the name check passes, but the two sides no longer agree on what was said
        var responderError = await Assert.ThrowsAsync<HandshakeException>(() => relayed.Responder);
        await Assert.ThrowsAsync<HandshakeException>(() => relayed.Initiator);
        Assert.Contains("failed authentication", responderError.Message);
    }

    [Theory]
    [InlineData(HelloFrame)]
    [InlineData(ReplyFrame)]
    [InlineData(RequestFrame)]
    public async Task Handshake_FrameTamperedBeforeRequestIsAccepted_FailsOnBothSides(int tamperedFrame)
    {
        // Arrange
        var secret = GraphSecret.Generate();

        // Act
        using var relayed = await RelayedHandshake.StartAsync(NewRequest(true), secret, secret,
            (index, frame) => index == tamperedFrame ? FlipLastByte(frame) : frame);

        // Assert
        await Assert.ThrowsAsync<HandshakeException>(() => relayed.Responder);
        await Assert.ThrowsAsync<HandshakeException>(() => relayed.Initiator);
    }

    [Fact]
    public async Task Handshake_TamperedAcknowledgement_IsRejectedByInitiator()
    {
        // Arrange
        var secret = GraphSecret.Generate();

        // Act
        using var relayed = await RelayedHandshake.StartAsync(NewRequest(true), secret, secret,
            (index, frame) => index == AckFrame ? FlipLastByte(frame) : frame);

        // Assert - a source never sends to an address it could not authenticate
        var initiatorError = await Assert.ThrowsAsync<HandshakeException>(() => relayed.Initiator);
        Assert.Contains("failed authentication", initiatorError.Message);
    }

    [Fact]
    public async Task Handshake_RecordedInitiatorFramesReplayedLater_AreRejected()
    {
        // Arrange - record a genuine handshake
        var secret = GraphSecret.Generate();
        using var genuine = await RelayedHandshake.StartAsync(NewRequest(true), secret, secret);
        await genuine.Initiator;
        var recorded = await genuine.Frames;

        using var connection = await LoopbackConnection.CreateAsync();
        var responder = DiscoveryHandshake.RespondAsync(connection.ResponderStream, TargetName, Acknowledgement,
            secret, CancellationToken.None, TestTimeout);

        // Act - an attacker without the secret plays the source's frames back to the same target
        await LoopbackConnection.WriteFrameAsync(connection.InitiatorStream, recorded[HelloFrame]);
        await LoopbackConnection.ReadFrameAsync(connection.InitiatorStream);
        await LoopbackConnection.WriteFrameAsync(connection.InitiatorStream, recorded[RequestFrame]);

        // Assert - the target used a new ephemeral key, so the old request no longer authenticates
        var error = await Assert.ThrowsAsync<HandshakeException>(() => responder);
        Assert.Contains("failed authentication", error.Message);
    }

    #endregion

    #region Malformed Input Tests

    [Fact]
    public async Task Respond_FrameLengthAboveLimit_IsRejectedWithoutReadingIt()
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();
        var responder = DiscoveryHandshake.RespondAsync(connection.ResponderStream, TargetName, Acknowledgement,
            GraphSecret.Generate(), CancellationToken.None, TestTimeout);
        var oversizedLength = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(oversizedLength, 100_000_000);

        // Act
        await connection.InitiatorStream.WriteAsync(oversizedLength);

        // Assert
        var error = await Assert.ThrowsAsync<HandshakeException>(() => responder);
        Assert.Contains("invalid length", error.Message);
    }

    [Fact]
    public async Task Respond_NegativeFrameLength_IsRejected()
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();
        var responder = DiscoveryHandshake.RespondAsync(connection.ResponderStream, TargetName, Acknowledgement,
            null, CancellationToken.None, TestTimeout);

        // Act
        await connection.InitiatorStream.WriteAsync(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF });

        // Assert
        await Assert.ThrowsAsync<HandshakeException>(() => responder);
    }

    [Theory]
    [InlineData(new byte[] { })]
    [InlineData(new byte[] { 1 })]
    [InlineData(new byte[] { 99, 1, 0, 0, 0, 0 })] // unknown protocol version
    [InlineData(new byte[] { 1, 7, 0, 0, 0, 0 })] // unknown mode
    [InlineData(new byte[] { 1, 1, 0, 50, 65 })] // name length runs past the end of the frame
    [InlineData(new byte[] { 1, 1, 0, 1, 65 })] // public key field missing
    public async Task Respond_MalformedHello_IsRejected(byte[] hello)
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();
        var responder = DiscoveryHandshake.RespondAsync(connection.ResponderStream, TargetName, Acknowledgement,
            GraphSecret.Generate(), CancellationToken.None, TestTimeout);

        // Act
        await LoopbackConnection.WriteFrameAsync(connection.InitiatorStream, hello);

        // Assert
        await Assert.ThrowsAsync<HandshakeException>(() => responder);
    }

    [Fact]
    public async Task Respond_HelloWithGarbagePublicKey_IsRejected()
    {
        // Arrange - a well-formed hello for this pipeline whose key field is not a key
        using var connection = await LoopbackConnection.CreateAsync();
        var responder = DiscoveryHandshake.RespondAsync(connection.ResponderStream, TargetName, Acknowledgement,
            GraphSecret.Generate(), CancellationToken.None, TestTimeout);
        var name = Encoding.UTF8.GetBytes(TargetName);
        byte[] garbageKey = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] hello = [1, 1, 0, (byte)name.Length, .. name, 0, (byte)garbageKey.Length, .. garbageKey];

        // Act
        await LoopbackConnection.WriteFrameAsync(connection.InitiatorStream, hello);
        await LoopbackConnection.ReadFrameAsync(connection.InitiatorStream);
        await LoopbackConnection.WriteFrameAsync(connection.InitiatorStream, new byte[64]);

        // Assert
        var error = await Assert.ThrowsAsync<HandshakeException>(() => responder);
        Assert.Contains("invalid key", error.Message);
    }

    [Fact]
    public async Task Respond_InsecureRequestThatIsNotJson_IsRejected()
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();
        var responder = DiscoveryHandshake.RespondAsync(connection.ResponderStream, TargetName, Acknowledgement,
            null, CancellationToken.None, TestTimeout);
        var name = Encoding.UTF8.GetBytes(TargetName);
        byte[] hello = [1, 0, 0, (byte)name.Length, .. name, 0, 0];

        // Act
        await LoopbackConnection.WriteFrameAsync(connection.InitiatorStream, hello);
        await LoopbackConnection.ReadFrameAsync(connection.InitiatorStream);
        await LoopbackConnection.WriteFrameAsync(connection.InitiatorStream, Encoding.UTF8.GetBytes("not json"));

        // Assert
        var error = await Assert.ThrowsAsync<HandshakeException>(() => responder);
        Assert.Contains("malformed request", error.Message);
    }

    [Fact]
    public async Task Respond_PeerClosesConnectionImmediately_IsRejected()
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();
        var responder = DiscoveryHandshake.RespondAsync(connection.ResponderStream, TargetName, Acknowledgement,
            GraphSecret.Generate(), CancellationToken.None, TestTimeout);

        // Act
        connection.CloseInitiator();

        // Assert
        await Assert.ThrowsAsync<HandshakeException>(() => responder);
    }

    #endregion

    #region Timeout and Cancellation Tests

    [Fact]
    public async Task Respond_PeerConnectsButSendsNothing_TimesOut()
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();

        // Act
        var responder = DiscoveryHandshake.RespondAsync(connection.ResponderStream, TargetName, Acknowledgement,
            GraphSecret.Generate(), CancellationToken.None, TimeSpan.FromMilliseconds(200));

        // Assert - a silent peer cannot hold up discovery for the pipelines that follow
        var error = await Assert.ThrowsAsync<HandshakeException>(() => responder);
        Assert.Contains("did not answer in time", error.Message);
    }

    [Fact]
    public async Task Initiate_PeerAcceptsButSendsNothing_TimesOut()
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();

        // Act
        var initiator = DiscoveryHandshake.InitiateAsync(connection.InitiatorStream, NewRequest(true), TargetName,
            GraphSecret.Generate(), CancellationToken.None, TimeSpan.FromMilliseconds(200));

        // Assert
        var error = await Assert.ThrowsAsync<HandshakeException>(() => initiator);
        Assert.Contains("did not answer in time", error.Message);
    }

    [Fact]
    public async Task Respond_PipelineCancelled_ThrowsOperationCanceledInsteadOfHandshakeFailure()
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();
        using var cts = new CancellationTokenSource();
        var responder = DiscoveryHandshake.RespondAsync(connection.ResponderStream, TargetName, Acknowledgement,
            GraphSecret.Generate(), cts.Token, TestTimeout);

        // Act
        await cts.CancelAsync();

        // Assert - shutting down must not be reported as a rejected peer
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => responder);
    }

    #endregion

    #region Argument Tests

    [Fact]
    public async Task Initiate_WithSecretButNoSessionKey_ThrowsArgumentException()
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();

        // Act & Assert
        await Assert.ThrowsAsync<ArgumentException>(() => DiscoveryHandshake.InitiateAsync(
            connection.InitiatorStream, NewRequest(false), TargetName, GraphSecret.Generate(),
            CancellationToken.None));
    }

    [Fact]
    public async Task Initiate_WithSessionKeyButNoSecret_ThrowsArgumentException()
    {
        // Arrange
        using var connection = await LoopbackConnection.CreateAsync();

        // Act & Assert - a session key must never be sent over an unprotected handshake
        await Assert.ThrowsAsync<ArgumentException>(() => DiscoveryHandshake.InitiateAsync(
            connection.InitiatorStream, NewRequest(true), TargetName, null, CancellationToken.None));
    }

    #endregion
}
