namespace DPorch.Runtime.Networking.Security;

/// <summary>
///     Outcome of comparing a message's counter with what a receiver expected next from that sender.
/// </summary>
enum SequenceResult
{
    /// <summary> The message is the next one in the sender's sequence. </summary>
    InOrder,

    /// <summary> The message is newer than expected, so one or more messages in between were missed. </summary>
    Gap,

    /// <summary> The message's counter was already seen or passed, so it is a duplicate or a replay. </summary>
    Replay
}

/// <summary>
///     Follows one sender's message counter to detect missed, duplicated and replayed messages.
/// </summary>
/// <remarks>
///     A sender's counter starts at zero and grows by one per message, and the transport keeps messages in order,
///     so anything other than the expected value means loss or interference. Not thread-safe: used only by the
///     receiving thread.
/// </remarks>
sealed class MessageSequenceTracker
{
    ulong _expectedCounter;

    /// <summary>
    ///     Records a counter that has already passed authentication and reports where it falls in the sequence.
    /// </summary>
    /// <param name="counter"> The counter carried by the message. </param>
    /// <param name="missedCount">
    ///     The number of messages skipped when the result is <see cref="SequenceResult.Gap" />; otherwise zero.
    /// </param>
    /// <returns> Whether the message is in order, follows a gap, or must be dropped as a replay. </returns>
    public SequenceResult Accept(ulong counter, out ulong missedCount)
    {
        missedCount = 0;

        if (counter < _expectedCounter)
            return SequenceResult.Replay;

        var result = SequenceResult.InOrder;

        if (counter > _expectedCounter)
        {
            missedCount = counter - _expectedCounter;
            result = SequenceResult.Gap;
        }

        // A counter at its maximum cannot be followed by anything, which a sender never reaches in practice
        _expectedCounter = counter == ulong.MaxValue ? ulong.MaxValue : counter + 1;

        return result;
    }
}
