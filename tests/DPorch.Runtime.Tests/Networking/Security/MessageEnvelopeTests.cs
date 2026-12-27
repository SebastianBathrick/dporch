using DPorch.Runtime.Networking.Security;

namespace DPorch.Runtime.Tests.Networking.Security;

/// <summary>
///     Tests for MessageEnvelope header reading, writing and associated data.
/// </summary>
public class MessageEnvelopeTests
{
    #region Header Tests

    [Theory]
    [InlineData(1, 0UL)]
    [InlineData(2, 1UL)]
    [InlineData(2, 0x0102030405060708UL)]
    [InlineData(255, ulong.MaxValue)]
    public void WriteHeader_ThenTryRead_ReturnsSameValues(byte version, ulong counter)
    {
        // Arrange
        byte[] body = [10, 20, 30];
        var frame = new byte[MessageEnvelope.HeaderSize + body.Length];
        body.CopyTo(frame, MessageEnvelope.HeaderSize);

        // Act
        MessageEnvelope.WriteHeader(frame, version, counter);
        var isRead = MessageEnvelope.TryRead(frame, out var readVersion, out var readCounter, out var readBody);

        // Assert
        Assert.True(isRead);
        Assert.Equal(version, readVersion);
        Assert.Equal(counter, readCounter);
        Assert.Equal(body, readBody.ToArray());
    }

    [Fact]
    public void WriteHeader_WritesCounterBigEndianAfterVersion()
    {
        // Arrange
        var frame = new byte[MessageEnvelope.HeaderSize];

        // Act
        MessageEnvelope.WriteHeader(frame, 2, 0x0102030405060708UL);

        // Assert
        Assert.Equal(new byte[] { 2, 1, 2, 3, 4, 5, 6, 7, 8 }, frame);
    }

    [Fact]
    public void TryRead_HeaderOnly_ReturnsEmptyBody()
    {
        // Arrange
        var frame = new byte[MessageEnvelope.HeaderSize];
        MessageEnvelope.WriteHeader(frame, 1, 9);

        // Act
        var isRead = MessageEnvelope.TryRead(frame, out _, out var counter, out var body);

        // Assert
        Assert.True(isRead);
        Assert.Equal(9UL, counter);
        Assert.True(body.IsEmpty);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(8)]
    public void TryRead_FrameShorterThanHeader_ReturnsFalse(int size)
    {
        // Act
        var isRead = MessageEnvelope.TryRead(new byte[size], out _, out _, out var body);

        // Assert
        Assert.False(isRead);
        Assert.True(body.IsEmpty);
    }

    #endregion

    #region Associated Data Tests

    [Fact]
    public void BuildAssociatedData_ContainsGuidThenVersion()
    {
        // Arrange
        var guid = Guid.NewGuid();

        // Act
        var associatedData = MessageEnvelope.BuildAssociatedData(guid, 2);

        // Assert
        Assert.Equal(MessageEnvelope.AssociatedDataSize, associatedData.Length);
        Assert.Equal(guid.ToByteArray(), associatedData[..MessageEnvelope.GuidSize]);
        Assert.Equal(2, associatedData[MessageEnvelope.GuidSize]);
    }

    [Fact]
    public void BuildAssociatedData_DiffersByGuidAndByVersion()
    {
        // Arrange
        var guid = Guid.NewGuid();

        // Act
        var original = MessageEnvelope.BuildAssociatedData(guid, 1);
        var otherGuid = MessageEnvelope.BuildAssociatedData(Guid.NewGuid(), 1);
        var otherVersion = MessageEnvelope.BuildAssociatedData(guid, 2);

        // Assert
        Assert.NotEqual(original, otherGuid);
        Assert.NotEqual(original, otherVersion);
    }

    #endregion
}
