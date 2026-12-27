namespace DPorch.Runtime.Networking.Security;

/// <summary>
///     Turns a sender's serialized output into the data frame sent to its targets, numbering each message and
///     sealing it with the sender's cipher.
/// </summary>
/// <remarks>
///     One instance covers one sender session and owns that session's counter, which starts at zero. Not
///     thread-safe: used only by the sending thread.
/// </remarks>
sealed class OutboundMessageProtector(Guid senderGuid, IMessageCipher cipher) : IDisposable
{
    readonly byte[] _associatedData = MessageEnvelope.BuildAssociatedData(senderGuid, cipher.Version);
    ulong _nextCounter;

    /// <summary>
    ///     Builds the data frame for the next message in this sender's sequence.
    /// </summary>
    /// <param name="payload"> The serialized pipeline output. </param>
    /// <returns> The frame to send after the sender's GUID frame. </returns>
    /// <exception cref="InvalidOperationException">
    ///     Thrown if the counter is exhausted, which would otherwise repeat a counter value.
    /// </exception>
    public byte[] Protect(ReadOnlySpan<byte> payload)
    {
        if (_nextCounter == ulong.MaxValue)
            throw new InvalidOperationException("Message counter exhausted for this sender session");

        var counter = _nextCounter++;
        var frame = new byte[MessageEnvelope.HeaderSize + cipher.GetSealedSize(payload.Length)];

        MessageEnvelope.WriteHeader(frame, cipher.Version, counter);
        cipher.Seal(counter, payload, _associatedData, frame.AsSpan(MessageEnvelope.HeaderSize));

        return frame;
    }

    /// <inheritdoc />
    public void Dispose()
    {
        cipher.Dispose();
    }
}
