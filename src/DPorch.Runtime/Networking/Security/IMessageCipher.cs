namespace DPorch.Runtime.Networking.Security;

/// <summary>
///     Protects the body of a pipeline message on the way out and restores it on the way in.
/// </summary>
/// <remarks>
///     One instance belongs to one sender session: the sender's instance only seals and each receiver's instance
///     only opens. A counter value must never be sealed twice by the same instance.
/// </remarks>
interface IMessageCipher : IDisposable
{
    /// <summary>
    ///     Gets the message format version this cipher produces and accepts.
    /// </summary>
    byte Version { get; }

    /// <summary>
    ///     Gets the size of the sealed body produced for a plaintext of the given size.
    /// </summary>
    int GetSealedSize(int plaintextSize);

    /// <summary>
    ///     Seals <paramref name="plaintext" /> into <paramref name="destination" />, which must be exactly
    ///     <see cref="GetSealedSize" /> bytes long.
    /// </summary>
    /// <param name="counter"> The message's position in the sender's sequence. </param>
    /// <param name="plaintext"> The serialized pipeline output. </param>
    /// <param name="associatedData"> Header bytes that are not sealed but must not be altered. </param>
    /// <param name="destination"> Receives the sealed body. </param>
    void Seal(ulong counter, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData, Span<byte> destination);

    /// <summary>
    ///     Restores the plaintext of a sealed body.
    /// </summary>
    /// <returns>
    ///     <c> false </c> if the body, counter or associated data are not exactly what the sender sealed.
    /// </returns>
    bool TryOpen(ulong counter, ReadOnlySpan<byte> sealedBody, ReadOnlySpan<byte> associatedData,
        out byte[] plaintext);
}
