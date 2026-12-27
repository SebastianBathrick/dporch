using System.Buffers.Binary;

namespace DPorch.Runtime.Networking.Security;

/// <summary>
///     Reads and writes the data frame of a pipeline message: a format version, the sender's message counter,
///     and the (possibly sealed) body.
/// </summary>
/// <remarks>
///     Layout: version (1 byte), counter (8 bytes, big-endian), body (remaining bytes). The sender's GUID
///     travels in a separate frame in front of this one.
/// </remarks>
static class MessageEnvelope
{
    #region Constants

    public const int HeaderSize = VersionSize + CounterSize;
    public const int GuidSize = 16;
    public const int AssociatedDataSize = GuidSize + VersionSize;

    const int VersionSize = 1;
    const int CounterSize = sizeof(ulong);
    const int VersionOffset = 0;
    const int CounterOffset = VersionOffset + VersionSize;

    #endregion

    /// <summary>
    ///     Writes the version and counter into the first <see cref="HeaderSize" /> bytes of
    ///     <paramref name="frame" />.
    /// </summary>
    public static void WriteHeader(Span<byte> frame, byte version, ulong counter)
    {
        frame[VersionOffset] = version;
        BinaryPrimitives.WriteUInt64BigEndian(frame.Slice(CounterOffset, CounterSize), counter);
    }

    /// <summary>
    ///     Splits a data frame into its version, counter and body.
    /// </summary>
    /// <returns> <c> false </c> if <paramref name="frame" /> is too short to hold a header. </returns>
    public static bool TryRead(ReadOnlySpan<byte> frame, out byte version, out ulong counter,
        out ReadOnlySpan<byte> body)
    {
        version = 0;
        counter = 0;
        body = default;

        if (frame.Length < HeaderSize)
            return false;

        version = frame[VersionOffset];
        counter = BinaryPrimitives.ReadUInt64BigEndian(frame.Slice(CounterOffset, CounterSize));
        body = frame[HeaderSize..];

        return true;
    }

    /// <summary>
    ///     Builds the bytes a cipher authenticates alongside the body, so a message cannot be re-attributed to
    ///     another sender or relabeled with another format version.
    /// </summary>
    public static byte[] BuildAssociatedData(Guid senderGuid, byte version)
    {
        var associatedData = new byte[AssociatedDataSize];

        senderGuid.TryWriteBytes(associatedData);
        associatedData[GuidSize] = version;

        return associatedData;
    }
}
