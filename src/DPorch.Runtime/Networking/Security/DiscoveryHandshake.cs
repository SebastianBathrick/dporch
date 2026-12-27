using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace DPorch.Runtime.Networking.Security;

/// <summary>
///     The exchange two pipelines run over TCP when a source pipeline has found the beacon of one of its targets.
///     The source learns where to send its messages; the target learns who the source is and how to read them.
/// </summary>
/// <remarks>
///     <para>
///         With a graph secret, both sides prove they hold it without ever sending it, and everything that
///         follows the first two frames is encrypted:
///     </para>
///     <list type="number">
///         <item> Initiator → responder: protocol version, mode, target name, ephemeral public key. </item>
///         <item> Responder → initiator: protocol version, mode, ephemeral public key. </item>
///         <item>
///             Both derive two one-time keys from the ephemeral key agreement, the graph secret and a hash of
///             frames 1 and 2.
///         </item>
///         <item> Initiator → responder: the encrypted <see cref="HandshakeRequest" />. </item>
///         <item> Responder → initiator: the encrypted acknowledgement (the target's input address). </item>
///     </list>
///     <para>
///         A peer without the secret cannot derive the keys, so frame 4 or 5 fails to authenticate. The
///         ephemeral keys are discarded afterwards, so a secret that leaks later cannot decrypt a recorded
///         handshake. Without a graph secret the same frames are exchanged with empty keys and frames 4 and 5 in
///         the clear. The two sides must agree on the mode.
///     </para>
///     <para>
///         Every frame is prefixed with its length as a 4-byte big-endian integer.
///     </para>
/// </remarks>
static class DiscoveryHandshake
{
    #region Constants

    const byte ProtocolVersion = 1;
    const byte InsecureMode = 0;
    const byte SecureMode = 1;

    const int DefaultTimeoutSeconds = 5;
    const int MaxFrameSize = 4096;
    const int FrameLengthSize = sizeof(int);
    const int FieldLengthSize = sizeof(ushort);

    const int KeySizeInBytes = 32;
    const int TagSizeInBytes = 16;
    const int NonceSizeInBytes = 12;

    const string InitiatorKeyLabel = "dporch handshake v1 initiator to responder";
    const string ResponderKeyLabel = "dporch handshake v1 responder to initiator";

    #endregion

    #region Client API

    /// <summary>
    ///     Runs the source pipeline's side of the handshake.
    /// </summary>
    /// <param name="stream"> A connected stream to the target pipeline's handshake listener. </param>
    /// <param name="request"> This pipeline's identity and, with a graph secret, its session key. </param>
    /// <param name="targetName"> The name of the target pipeline this handshake is meant for. </param>
    /// <param name="graphSecret"> The shared graph secret, or <c> null </c> to run unprotected. </param>
    /// <param name="cancelTkn"> Cancels the handshake. </param>
    /// <param name="timeout"> How long the whole exchange may take. Defaults to five seconds. </param>
    /// <returns> The target's acknowledgement. </returns>
    /// <exception cref="HandshakeException"> Thrown if the handshake fails or times out. </exception>
    /// <exception cref="OperationCanceledException"> Thrown if <paramref name="cancelTkn" /> is cancelled. </exception>
    public static Task<byte[]> InitiateAsync(Stream stream,
        HandshakeRequest request,
        string targetName,
        byte[]? graphSecret,
        CancellationToken cancelTkn,
        TimeSpan? timeout = null)
    {
        var isSecure = graphSecret != null;

        if (isSecure && request.SessionKey?.Length != AesGcmMessageCipher.KeySizeInBytes)
            throw new ArgumentException("A session key is required when a graph secret is used", nameof(request));

        if (!isSecure && request.SessionKey != null)
            throw new ArgumentException("A session key cannot be sent without a graph secret", nameof(request));

        return RunAsync(async tkn =>
        {
            using var ephemeralKey = isSecure ? CreateEphemeralKey() : null;

            var hello = BuildHello(GetMode(isSecure), targetName, ExportPublicKey(ephemeralKey));
            await WriteFrameAsync(stream, hello, tkn);

            var reply = await ReadFrameAsync(stream, tkn);
            ParseReply(reply, out var peerMode, out var peerPublicKey);

            if (peerMode != GetMode(isSecure))
                throw new HandshakeException(isSecure
                    ? "the target pipeline is running without a graph secret"
                    : "the target pipeline requires a graph secret");

            var payload = SerializeRequest(request);

            try
            {
                if (!isSecure)
                {
                    await WriteFrameAsync(stream, payload, tkn);

                    return await ReadFrameAsync(stream, tkn);
                }

                using var keys = DeriveKeys(ephemeralKey!, peerPublicKey, graphSecret!, hello, reply);

                await WriteFrameAsync(stream, Seal(keys.InitiatorKey, payload, keys.TranscriptHash), tkn);

                byte[] sealedAck;

                try
                {
                    sealedAck = await ReadFrameAsync(stream, tkn);
                }
                catch (IOException ex)
                {
                    // A target that cannot open the request hangs up without saying why, as it would for anyone
                    // who does not hold its secret, so this is the usual sign of two different secrets
                    throw new HandshakeException(
                        "the target pipeline did not accept the request (graph secrets most likely do not match)",
                        ex);
                }

                return Open(keys.ResponderKey, sealedAck, keys.TranscriptHash) ??
                       throw new HandshakeException(
                           "the target pipeline's reply failed authentication (graph secrets do not match)");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }, cancelTkn, timeout);
    }

    /// <summary>
    ///     Runs the target pipeline's side of the handshake.
    /// </summary>
    /// <param name="stream"> The accepted connection from a source pipeline. </param>
    /// <param name="selfName"> This pipeline's name. Handshakes meant for another pipeline are refused. </param>
    /// <param name="acknowledgement"> What to tell an accepted source: this pipeline's input address. </param>
    /// <param name="graphSecret"> The shared graph secret, or <c> null </c> to run unprotected. </param>
    /// <param name="cancelTkn"> Cancels the handshake. </param>
    /// <param name="timeout"> How long the whole exchange may take. Defaults to five seconds. </param>
    /// <returns> The source pipeline's identity and, with a graph secret, its session key. </returns>
    /// <exception cref="HandshakeException"> Thrown if the handshake fails or times out. </exception>
    /// <exception cref="OperationCanceledException"> Thrown if <paramref name="cancelTkn" /> is cancelled. </exception>
    public static Task<HandshakeRequest> RespondAsync(Stream stream,
        string selfName,
        byte[] acknowledgement,
        byte[]? graphSecret,
        CancellationToken cancelTkn,
        TimeSpan? timeout = null)
    {
        var isSecure = graphSecret != null;

        return RunAsync(async tkn =>
        {
            var hello = await ReadFrameAsync(stream, tkn);
            ParseHello(hello, out var peerMode, out var targetName, out var peerPublicKey);

            using var ephemeralKey = isSecure ? CreateEphemeralKey() : null;

            // Reply before refusing so the source can report why it was turned away
            var reply = BuildReply(GetMode(isSecure), ExportPublicKey(ephemeralKey));
            await WriteFrameAsync(stream, reply, tkn);

            if (peerMode != GetMode(isSecure))
                throw new HandshakeException(isSecure
                    ? "the source pipeline is running without a graph secret"
                    : "the source pipeline requires a graph secret");

            if (targetName != selfName)
                throw new HandshakeException($"the handshake was meant for pipeline '{targetName}'");

            var requestFrame = await ReadFrameAsync(stream, tkn);

            if (!isSecure)
            {
                var plainRequest = DeserializeRequest(requestFrame, false);
                await WriteFrameAsync(stream, acknowledgement, tkn);

                return plainRequest;
            }

            using var keys = DeriveKeys(ephemeralKey!, peerPublicKey, graphSecret!, hello, reply);

            var payload = Open(keys.InitiatorKey, requestFrame, keys.TranscriptHash) ??
                          throw new HandshakeException(
                              "the source pipeline's request failed authentication (graph secrets do not match)");

            try
            {
                var request = DeserializeRequest(payload, true);
                await WriteFrameAsync(stream, Seal(keys.ResponderKey, acknowledgement, keys.TranscriptHash), tkn);

                return request;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }, cancelTkn, timeout);
    }

    #endregion

    #region Exchange Helpers

    static async Task<T> RunAsync<T>(Func<CancellationToken, Task<T>> exchange,
        CancellationToken cancelTkn,
        TimeSpan? timeout)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancelTkn);
        timeoutCts.CancelAfter(timeout ?? TimeSpan.FromSeconds(DefaultTimeoutSeconds));

        try
        {
            return await exchange(timeoutCts.Token);
        }
        catch (OperationCanceledException) when (!cancelTkn.IsCancellationRequested)
        {
            throw new HandshakeException("the other pipeline did not answer in time");
        }
        catch (EndOfStreamException ex)
        {
            throw new HandshakeException("the other pipeline closed the connection before the handshake finished",
                ex);
        }
        catch (IOException ex)
        {
            throw new HandshakeException($"the connection failed ({ex.Message})", ex);
        }
        catch (CryptographicException ex)
        {
            throw new HandshakeException("the other pipeline sent an invalid key", ex);
        }
        catch (JsonException ex)
        {
            throw new HandshakeException("the other pipeline sent a malformed request", ex);
        }
    }

    static async Task WriteFrameAsync(Stream stream, byte[] frame, CancellationToken cancelTkn)
    {
        if (frame.Length > MaxFrameSize)
            throw new HandshakeException($"a handshake frame of {frame.Length} bytes is too large to send");

        // Length and content are written together so a frame is never split across two small packets
        var buffer = new byte[FrameLengthSize + frame.Length];

        BinaryPrimitives.WriteInt32BigEndian(buffer, frame.Length);
        frame.CopyTo(buffer, FrameLengthSize);

        await stream.WriteAsync(buffer, cancelTkn);
        await stream.FlushAsync(cancelTkn);

        CryptographicOperations.ZeroMemory(buffer);
    }

    static async Task<byte[]> ReadFrameAsync(Stream stream, CancellationToken cancelTkn)
    {
        var lengthBuffer = new byte[FrameLengthSize];
        await stream.ReadExactlyAsync(lengthBuffer, cancelTkn);

        var length = BinaryPrimitives.ReadInt32BigEndian(lengthBuffer);

        if (length < 0 || length > MaxFrameSize)
            throw new HandshakeException("the other pipeline sent a frame with an invalid length");

        var frame = new byte[length];
        await stream.ReadExactlyAsync(frame, cancelTkn);

        return frame;
    }

    static byte GetMode(bool isSecure)
    {
        return isSecure ? SecureMode : InsecureMode;
    }

    #endregion

    #region Frame Encoding

    // Hello: version (1), mode (1), target name (length-prefixed UTF-8), public key (length-prefixed)
    static byte[] BuildHello(byte mode, string targetName, byte[] publicKey)
    {
        var nameBytes = Encoding.UTF8.GetBytes(targetName);
        var hello = new byte[2 + FieldLengthSize + nameBytes.Length + FieldLengthSize + publicKey.Length];
        var offset = 0;

        hello[offset++] = ProtocolVersion;
        hello[offset++] = mode;
        WriteField(hello, ref offset, nameBytes);
        WriteField(hello, ref offset, publicKey);

        return hello;
    }

    static void ParseHello(byte[] hello, out byte mode, out string targetName, out byte[] publicKey)
    {
        var offset = 0;

        mode = ReadVersionAndMode(hello, ref offset);
        targetName = Encoding.UTF8.GetString(ReadField(hello, ref offset));
        publicKey = ReadField(hello, ref offset);
    }

    // Reply: version (1), mode (1), public key (length-prefixed)
    static byte[] BuildReply(byte mode, byte[] publicKey)
    {
        var reply = new byte[2 + FieldLengthSize + publicKey.Length];
        var offset = 0;

        reply[offset++] = ProtocolVersion;
        reply[offset++] = mode;
        WriteField(reply, ref offset, publicKey);

        return reply;
    }

    static void ParseReply(byte[] reply, out byte mode, out byte[] publicKey)
    {
        var offset = 0;

        mode = ReadVersionAndMode(reply, ref offset);
        publicKey = ReadField(reply, ref offset);
    }

    static byte ReadVersionAndMode(byte[] frame, ref int offset)
    {
        if (frame.Length < 2)
            throw new HandshakeException("the other pipeline sent a malformed handshake frame");

        var version = frame[offset++];

        if (version != ProtocolVersion)
            throw new HandshakeException(
                $"the other pipeline uses handshake version {version}, but this one uses {ProtocolVersion}");

        var mode = frame[offset++];

        if (mode != SecureMode && mode != InsecureMode)
            throw new HandshakeException("the other pipeline sent an unknown handshake mode");

        return mode;
    }

    static void WriteField(byte[] frame, ref int offset, byte[] field)
    {
        if (field.Length > ushort.MaxValue)
            throw new HandshakeException("a handshake field is too large to send");

        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(offset, FieldLengthSize), (ushort)field.Length);
        offset += FieldLengthSize;
        field.CopyTo(frame, offset);
        offset += field.Length;
    }

    static byte[] ReadField(byte[] frame, ref int offset)
    {
        if (frame.Length - offset < FieldLengthSize)
            throw new HandshakeException("the other pipeline sent a malformed handshake frame");

        var length = BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(offset, FieldLengthSize));
        offset += FieldLengthSize;

        if (frame.Length - offset < length)
            throw new HandshakeException("the other pipeline sent a malformed handshake frame");

        var field = frame.AsSpan(offset, length).ToArray();
        offset += length;

        return field;
    }

    static byte[] SerializeRequest(HandshakeRequest request)
    {
        var payload = new RequestPayload(request.Source.Name, request.Source.Guid, request.SessionKey);

        return JsonSerializer.SerializeToUtf8Bytes(payload);
    }

    static HandshakeRequest DeserializeRequest(byte[] payloadBytes, bool isSecure)
    {
        var payload = JsonSerializer.Deserialize<RequestPayload>(payloadBytes);

        if (payload?.Name == null)
            throw new HandshakeException("the source pipeline sent a malformed request");

        if (isSecure && payload.SessionKey?.Length != AesGcmMessageCipher.KeySizeInBytes)
            throw new HandshakeException("the source pipeline did not send a valid session key");

        if (!isSecure && payload.SessionKey != null)
            throw new HandshakeException("the source pipeline sent a session key without a graph secret");

        return new HandshakeRequest(new InputSourcePipelineInfo(payload.Name, payload.Guid), payload.SessionKey);
    }

    #endregion

    #region Cryptography

    static ECDiffieHellman CreateEphemeralKey()
    {
        return ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    }

    static byte[] ExportPublicKey(ECDiffieHellman? ephemeralKey)
    {
        return ephemeralKey?.ExportSubjectPublicKeyInfo() ?? [];
    }

    static HandshakeKeys DeriveKeys(ECDiffieHellman ephemeralKey,
        byte[] peerPublicKey,
        byte[] graphSecret,
        byte[] hello,
        byte[] reply)
    {
        if (peerPublicKey.Length == 0)
            throw new HandshakeException("the other pipeline did not send a key");

        byte[]? agreement = null;
        byte[]? pseudoRandomKey = null;

        try
        {
            using var peerKey = ECDiffieHellman.Create();
            peerKey.ImportSubjectPublicKeyInfo(peerPublicKey, out var bytesRead);

            if (bytesRead != peerPublicKey.Length || peerKey.KeySize != ephemeralKey.KeySize)
                throw new HandshakeException("the other pipeline sent an invalid key");

            using var peerPublic = peerKey.PublicKey;

            // The graph secret keys the extraction, so the result is unknown to anyone without it, and the
            // ephemeral agreement feeds it, so the result is unknown to anyone who only learns the secret later
            agreement = ephemeralKey.DeriveKeyFromHash(peerPublic, HashAlgorithmName.SHA256);
            pseudoRandomKey = HKDF.Extract(HashAlgorithmName.SHA256, agreement, graphSecret);

            var transcriptHash = HashTranscript(hello, reply);

            return new HandshakeKeys(
                ExpandKey(pseudoRandomKey, InitiatorKeyLabel, transcriptHash),
                ExpandKey(pseudoRandomKey, ResponderKeyLabel, transcriptHash),
                transcriptHash);
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException
                                       or PlatformNotSupportedException)
        {
            // A key that is not a valid point on the expected curve is reported differently by each platform's
            // cryptography library: Windows, for example, throws PlatformNotSupportedException on import
            throw new HandshakeException("the other pipeline sent an invalid key", ex);
        }
        finally
        {
            if (agreement != null)
                CryptographicOperations.ZeroMemory(agreement);

            if (pseudoRandomKey != null)
                CryptographicOperations.ZeroMemory(pseudoRandomKey);
        }
    }

    static byte[] ExpandKey(byte[] pseudoRandomKey, string label, byte[] transcriptHash)
    {
        var labelBytes = Encoding.UTF8.GetBytes(label);
        var info = new byte[labelBytes.Length + transcriptHash.Length];

        labelBytes.CopyTo(info, 0);
        transcriptHash.CopyTo(info, labelBytes.Length);

        return HKDF.Expand(HashAlgorithmName.SHA256, pseudoRandomKey, KeySizeInBytes, info);
    }

    // Each frame is hashed with its length so that the two frames cannot be re-split into different ones
    static byte[] HashTranscript(byte[] hello, byte[] reply)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> length = stackalloc byte[FrameLengthSize];

        BinaryPrimitives.WriteInt32BigEndian(length, hello.Length);
        hash.AppendData(length);
        hash.AppendData(hello);

        BinaryPrimitives.WriteInt32BigEndian(length, reply.Length);
        hash.AppendData(length);
        hash.AppendData(reply);

        return hash.GetHashAndReset();
    }

    // Each handshake key seals exactly one frame, so a fixed all-zero nonce is never reused under a key
    static byte[] Seal(byte[] key, byte[] plaintext, byte[] associatedData)
    {
        using var aes = new AesGcm(key, TagSizeInBytes);

        Span<byte> nonce = stackalloc byte[NonceSizeInBytes];
        nonce.Clear();

        var sealedFrame = new byte[plaintext.Length + TagSizeInBytes];

        aes.Encrypt(nonce, plaintext, sealedFrame.AsSpan(0, plaintext.Length),
            sealedFrame.AsSpan(plaintext.Length), associatedData);

        return sealedFrame;
    }

    static byte[]? Open(byte[] key, byte[] sealedFrame, byte[] associatedData)
    {
        if (sealedFrame.Length < TagSizeInBytes)
            return null;

        using var aes = new AesGcm(key, TagSizeInBytes);

        Span<byte> nonce = stackalloc byte[NonceSizeInBytes];
        nonce.Clear();

        var plaintextSize = sealedFrame.Length - TagSizeInBytes;
        var plaintext = new byte[plaintextSize];

        try
        {
            aes.Decrypt(nonce, sealedFrame.AsSpan(0, plaintextSize), sealedFrame.AsSpan(plaintextSize), plaintext,
                associatedData);
        }
        catch (CryptographicException)
        {
            return null;
        }

        return plaintext;
    }

    #endregion

    #region Types

    sealed record RequestPayload(string Name, Guid Guid, byte[]? SessionKey);

    sealed class HandshakeKeys(byte[] initiatorKey, byte[] responderKey, byte[] transcriptHash) : IDisposable
    {
        public byte[] InitiatorKey { get; } = initiatorKey;
        public byte[] ResponderKey { get; } = responderKey;
        public byte[] TranscriptHash { get; } = transcriptHash;

        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(InitiatorKey);
            CryptographicOperations.ZeroMemory(ResponderKey);
        }
    }

    #endregion
}
