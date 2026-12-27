using DPorch.Logging;

namespace DPorch.Runtime.Networking.Security;

/// <summary>
///     Decides which received network messages are let through to a pipeline's input queues.
/// </summary>
/// <remarks>
///     <para>
///         Every message must come from a source that completed the discovery handshake and must pass that
///         source's <see cref="InboundMessageVerifier" />. Anything else is dropped and logged, never thrown, so
///         a stray or hostile message cannot stop the pipeline.
///     </para>
///     <para>
///         Not thread-safe: used only by the receiving thread.
///     </para>
/// </remarks>
sealed class InboundMessageGate : IDisposable
{
    #region Constants

    const int ExpectedFrameCount = 2;
    const int GuidFrameIndex = 0;
    const int DataFrameIndex = 1;

    // Dropped messages may arrive in bulk, so only the first and every Nth are logged as warnings
    const ulong DropWarningInterval = 1000;

    #endregion

    #region Fields

    readonly ILogger _log;
    readonly Dictionary<Guid, Source> _sources = [];
    ulong _droppedCount;

    #endregion

    /// <summary>
    ///     Creates a gate that accepts messages from the given sources only.
    /// </summary>
    /// <param name="sources"> The handshake result of every source pipeline allowed to send to this one. </param>
    /// <param name="log"> Logger for dropped and missed messages. </param>
    public InboundMessageGate(IReadOnlyList<HandshakeRequest> sources, ILogger log)
    {
        _log = log;

        foreach (var request in sources)
        {
            var guid = request.Source.Guid;
            var verifier = new InboundMessageVerifier(guid, MessageCipherFactory.Create(request.SessionKey));

            _sources[guid] = new Source(request.Source.Name, verifier);
        }
    }

    /// <summary>
    ///     Gets the number of messages dropped so far.
    /// </summary>
    public ulong DroppedCount => _droppedCount;

    /// <summary>
    ///     Checks a received multipart message and, if it is acceptable, returns who sent it and what it carries.
    /// </summary>
    /// <param name="frames"> The frames of one received message: sender GUID, then the data frame. </param>
    /// <param name="sourceGuid"> The GUID of the source pipeline that sent the message. </param>
    /// <param name="payload"> The serialized pipeline output carried by the message. </param>
    /// <returns> <c> true </c> if the message should be queued; <c> false </c> if it was dropped. </returns>
    public bool TryAccept(IReadOnlyList<byte[]> frames, out Guid sourceGuid, out byte[] payload)
    {
        sourceGuid = Guid.Empty;
        payload = [];

        if (frames.Count != ExpectedFrameCount || frames[GuidFrameIndex].Length != MessageEnvelope.GuidSize)
            return Drop("it is not a DPorch message", null);

        var guid = new Guid(frames[GuidFrameIndex]);

        if (!_sources.TryGetValue(guid, out var source))
            return Drop("its sender did not complete the discovery handshake", null);

        var result = source.Verifier.Verify(frames[DataFrameIndex], out var opened, out var missedCount);

        switch (result)
        {
            case InboundMessageResult.Accepted:
                break;
            case InboundMessageResult.AcceptedAfterGap:
                _log.Warn("Missed {Count} message(s) from source pipeline {Name}", missedCount, source.Name);

                break;
            case InboundMessageResult.DroppedWrongVersion:
                return Drop("it does not use this pipeline's message format (encrypted vs. unencrypted)",
                    source.Name);
            case InboundMessageResult.DroppedAuthenticationFailed:
                return Drop("it failed authentication", source.Name);
            case InboundMessageResult.DroppedReplay:
                return Drop("it is a duplicate or replay of an earlier message", source.Name);
            default:
                return Drop("it is malformed", source.Name);
        }

        sourceGuid = guid;
        payload = opened;

        return true;
    }

    /// <inheritdoc />
    public void Dispose()
    {
        foreach (var source in _sources.Values)
            source.Verifier.Dispose();

        _sources.Clear();
    }

    bool Drop(string reason, string? sourceName)
    {
        _droppedCount++;

        var claimedSource = sourceName ?? "an unknown sender";

        if (_droppedCount == 1 || _droppedCount % DropWarningInterval == 0)
            _log.Warn("Dropped a message from {Source} because {Reason} ({Count} dropped so far)", claimedSource,
                reason, _droppedCount);
        else
            _log.Trace("Dropped a message from {Source} because {Reason}", claimedSource, reason);

        return false;
    }

    readonly record struct Source(string Name, InboundMessageVerifier Verifier);
}
