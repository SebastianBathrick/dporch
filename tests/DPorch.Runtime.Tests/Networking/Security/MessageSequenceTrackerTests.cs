using DPorch.Runtime.Networking.Security;

namespace DPorch.Runtime.Tests.Networking.Security;

/// <summary>
///     Tests for MessageSequenceTracker gap, duplicate and replay detection.
/// </summary>
public class MessageSequenceTrackerTests
{
    [Fact]
    public void Accept_CountersInOrderFromZero_AreAllInOrder()
    {
        // Arrange
        var tracker = new MessageSequenceTracker();

        // Act & Assert
        for (ulong counter = 0; counter < 100; counter++)
        {
            Assert.Equal(SequenceResult.InOrder, tracker.Accept(counter, out var missedCount));
            Assert.Equal(0UL, missedCount);
        }
    }

    [Fact]
    public void Accept_FirstCounterNotZero_ReportsGap()
    {
        // Arrange
        var tracker = new MessageSequenceTracker();

        // Act
        var result = tracker.Accept(3, out var missedCount);

        // Assert - messages 0, 1 and 2 never arrived
        Assert.Equal(SequenceResult.Gap, result);
        Assert.Equal(3UL, missedCount);
    }

    [Theory]
    [InlineData(2UL, 1UL)]
    [InlineData(5UL, 4UL)]
    [InlineData(1001UL, 1000UL)]
    public void Accept_SkippedCounters_ReportsNumberMissed(ulong nextCounter, ulong expectedMissed)
    {
        // Arrange
        var tracker = new MessageSequenceTracker();
        tracker.Accept(0, out _);

        // Act
        var result = tracker.Accept(nextCounter, out var missedCount);

        // Assert
        Assert.Equal(SequenceResult.Gap, result);
        Assert.Equal(expectedMissed, missedCount);
    }

    [Fact]
    public void Accept_AfterGap_ContinuesFromNewPosition()
    {
        // Arrange
        var tracker = new MessageSequenceTracker();
        tracker.Accept(0, out _);
        tracker.Accept(10, out _);

        // Act
        var result = tracker.Accept(11, out var missedCount);

        // Assert
        Assert.Equal(SequenceResult.InOrder, result);
        Assert.Equal(0UL, missedCount);
    }

    [Fact]
    public void Accept_SameCounterTwice_ReportsReplay()
    {
        // Arrange
        var tracker = new MessageSequenceTracker();
        tracker.Accept(0, out _);

        // Act
        var result = tracker.Accept(0, out var missedCount);

        // Assert
        Assert.Equal(SequenceResult.Replay, result);
        Assert.Equal(0UL, missedCount);
    }

    [Fact]
    public void Accept_OlderCounter_ReportsReplay()
    {
        // Arrange
        var tracker = new MessageSequenceTracker();
        for (ulong counter = 0; counter < 5; counter++)
            tracker.Accept(counter, out _);

        // Act
        var result = tracker.Accept(2, out _);

        // Assert
        Assert.Equal(SequenceResult.Replay, result);
    }

    [Fact]
    public void Accept_CounterSkippedByGap_IsReplayWhenItArrivesLate()
    {
        // Arrange - message 1 is skipped
        var tracker = new MessageSequenceTracker();
        tracker.Accept(0, out _);
        tracker.Accept(2, out _);

        // Act
        var result = tracker.Accept(1, out _);

        // Assert - the transport keeps order, so a late message can only be a replay
        Assert.Equal(SequenceResult.Replay, result);
    }

    [Fact]
    public void Accept_Replay_DoesNotMoveExpectedCounter()
    {
        // Arrange
        var tracker = new MessageSequenceTracker();
        tracker.Accept(0, out _);
        tracker.Accept(1, out _);
        tracker.Accept(0, out _);

        // Act
        var result = tracker.Accept(2, out var missedCount);

        // Assert
        Assert.Equal(SequenceResult.InOrder, result);
        Assert.Equal(0UL, missedCount);
    }

    [Fact]
    public void Accept_MaximumCounter_DoesNotWrapAround()
    {
        // Arrange
        var tracker = new MessageSequenceTracker();
        tracker.Accept(ulong.MaxValue, out _);

        // Act
        var result = tracker.Accept(0, out _);

        // Assert - wrapping would let every old message be replayed
        Assert.Equal(SequenceResult.Replay, result);
    }
}
