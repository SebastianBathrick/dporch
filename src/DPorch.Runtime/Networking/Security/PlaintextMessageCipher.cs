namespace DPorch.Runtime.Networking.Security;

/// <summary>
///     Passes message bodies through unchanged. Used when a pipeline runs without a graph secret.
/// </summary>
/// <remarks>
///     Provides no secrecy and no authentication. Messages still carry a counter, so loss and duplication are
///     detected, but anyone on the network can read or forge them.
/// </remarks>
sealed class PlaintextMessageCipher : IMessageCipher
{
    public const byte CipherVersion = 1;

    /// <inheritdoc />
    public byte Version => CipherVersion;

    /// <inheritdoc />
    public int GetSealedSize(int plaintextSize)
    {
        return plaintextSize;
    }

    /// <inheritdoc />
    public void Seal(ulong counter, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData,
        Span<byte> destination)
    {
        if (destination.Length != plaintext.Length)
            throw new ArgumentException("Destination size does not match the sealed size", nameof(destination));

        plaintext.CopyTo(destination);
    }

    /// <inheritdoc />
    public bool TryOpen(ulong counter, ReadOnlySpan<byte> sealedBody, ReadOnlySpan<byte> associatedData,
        out byte[] plaintext)
    {
        plaintext = sealedBody.ToArray();

        return true;
    }

    /// <inheritdoc />
    public void Dispose()
    {
    }
}
