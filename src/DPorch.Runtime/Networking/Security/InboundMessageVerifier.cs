namespace DPorch.Runtime.Networking.Security;

/// <summary>
///     Outcome of checking a received data frame against what its claimed sender could have produced.
/// </summary>
enum InboundMessageResult
{
    /// <summary> The message is authentic and next in the sender's sequence. </summary>
    Accepted,

    /// <summary> The message is authentic, but one or more messages before it never arrived. </summary>
    AcceptedAfterGap,

    /// <summary> The frame is too short to be a message. </summary>
    DroppedMalformed,

    /// <summary> The frame uses a different format version than this pipeline, e.g. plaintext vs. encrypted. </summary>
    DroppedWrongVersion,

    /// <summary> The body could not be authenticated with the sender's session key. </summary>
    DroppedAuthenticationFailed,

    /// <summary> The message's counter was already seen, so it is a duplicate or a replay. </summary>
    DroppedReplay
}

/// <summary>
///     Checks and opens the data frames received from one source pipeline.
/// </summary>
/// <remarks>
///     A frame is only accepted if it uses this pipeline's message format, opens with the source's cipher, and
///     carries a counter that has not been seen before. The counter is only recorded after the frame has been
///     authenticated, so forged frames cannot disturb the sequence. Not thread-safe: used only by the receiving
///     thread.
/// </remarks>
sealed class InboundMessageVerifier(Guid sourceGuid, IMessageCipher cipher) : IDisposable
{
    readonly byte[] _associatedData = MessageEnvelope.BuildAssociatedData(sourceGuid, cipher.Version);
    readonly MessageSequenceTracker _sequence = new();

    /// <summary>
    ///     Checks a data frame and, if it is acceptable, returns the serialized output it carries.
    /// </summary>
    /// <param name="frame"> The data frame that followed the source's GUID frame. </param>
    /// <param name="payload"> The serialized pipeline output, or an empty array if the frame was dropped. </param>
    /// <param name="missedCount">
    ///     The number of missed messages when the result is <see cref="InboundMessageResult.AcceptedAfterGap" />;
    ///     otherwise zero.
    /// </param>
    public InboundMessageResult Verify(ReadOnlySpan<byte> frame, out byte[] payload, out ulong missedCount)
    {
        payload = [];
        missedCount = 0;

        if (!MessageEnvelope.TryRead(frame, out var version, out var counter, out var body))
            return InboundMessageResult.DroppedMalformed;

        // Refusing other versions stops a plaintext message from being accepted by an encrypted pipeline
        if (version != cipher.Version)
            return InboundMessageResult.DroppedWrongVersion;

        if (!cipher.TryOpen(counter, body, _associatedData, out var opened))
            return InboundMessageResult.DroppedAuthenticationFailed;

        switch (_sequence.Accept(counter, out missedCount))
        {
            case SequenceResult.Replay:
                return InboundMessageResult.DroppedReplay;
            case SequenceResult.Gap:
                payload = opened;

                return InboundMessageResult.AcceptedAfterGap;
            default:
                payload = opened;

                return InboundMessageResult.Accepted;
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        cipher.Dispose();
    }
}
