using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using DPorch.Logging;
using DPorch.Runtime.Networking;
using DPorch.Runtime.Networking.Security;
using DPorch.Runtime.Tests.TestHelpers;

namespace DPorch.Runtime.Tests.Networking;

/// <summary>
///     Tests for how UdpFinder treats the beacons it hears. Beacon packets are sent to the finder over the loopback
///     address, and the beacons' handshake listeners are played by the tests.
/// </summary>
public class UdpFinderTests
{
    private const string TargetName = "target";
    private const string Acknowledgement = "tcp://192.168.1.20:50123";
    private const string FailedLogMessage =
        "Handshake with a beacon named {Name} at {Endpoint} failed: {Reason}. Still searching";

    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(15);

    private static int GetFreeUdpPort()
    {
        using var udpClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));

        return ((IPEndPoint)udpClient.Client.LocalEndPoint!).Port;
    }

    private static HandshakeRequest NewRequest(bool isSecure)
    {
        return new HandshakeRequest(new InputSourcePipelineInfo("source", Guid.NewGuid()),
            isSecure ? GraphSecret.Generate() : null);
    }

    private static async Task SendToFinderAsync(int discoveryPort, byte[] packet)
    {
        using var udpClient = new UdpClient();
        await udpClient.SendAsync(packet, new IPEndPoint(IPAddress.Loopback, discoveryPort));
    }

    private static Task SendBeaconAsync(int discoveryPort, string name, int listenerPort)
    {
        return SendToFinderAsync(discoveryPort,
            JsonSerializer.SerializeToUtf8Bytes(new BeaconInfo(name, listenerPort)));
    }

    /// <summary>
    ///     Plays a beacon's handshake listener: answers every connection as a target pipeline holding the given
    ///     secret would, and records the requests it accepted.
    /// </summary>
    private sealed class FakeBeaconListener : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private readonly List<HandshakeRequest> _accepted = [];
        private int _connectionCount;

        public FakeBeaconListener(byte[]? graphSecret)
        {
            _listener.Start();
            _ = AcceptLoopAsync(graphSecret);
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
        public int ConnectionCount => Volatile.Read(ref _connectionCount);

        public IReadOnlyList<HandshakeRequest> Accepted
        {
            get
            {
                lock (_accepted)
                    return _accepted.ToList();
            }
        }

        private async Task AcceptLoopAsync(byte[]? graphSecret)
        {
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    using var client = await _listener.AcceptTcpClientAsync(_cts.Token);
                    Interlocked.Increment(ref _connectionCount);

                    try
                    {
                        await using var stream = client.GetStream();
                        var request = await DiscoveryHandshake.RespondAsync(stream, TargetName,
                            Encoding.UTF8.GetBytes(Acknowledgement), graphSecret, _cts.Token);

                        lock (_accepted)
                            _accepted.Add(request);
                    }
                    catch (HandshakeException)
                    {
                        // Hang up, as UdpBeacon does
                    }
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (SocketException)
            {
            }
        }

        public void Dispose()
        {
            _cts.Cancel();
            _listener.Stop();
            _cts.Dispose();
        }
    }

    [Fact]
    public async Task DiscoverAsync_GenuineBeacon_ReturnsAcknowledgementAndDeliversRequest()
    {
        // Arrange
        var secret = GraphSecret.Generate();
        var request = NewRequest(true);
        var discoveryPort = GetFreeUdpPort();
        var log = new CapturingLogger();
        using var cts = new CancellationTokenSource();
        using var genuine = new FakeBeaconListener(secret);
        using var finder = new UdpFinder(request, secret, [TargetName], discoveryPort, log, cts.Token);

        // Act
        var discovery = finder.DiscoverAsync();
        await SendBeaconAsync(discoveryPort, TargetName, genuine.Port);
        var acks = await discovery.WaitAsync(TestTimeout);

        // Assert
        Assert.Equal(Acknowledgement, Assert.Single(acks));
        var delivered = Assert.Single(genuine.Accepted);
        Assert.Equal(request.Source, delivered.Source);
        Assert.Equal(request.SessionKey, delivered.SessionKey);
        Assert.Empty(log.GetMessages(LogLevel.Warning));
    }

    [Fact]
    public async Task DiscoverAsync_PacketsThatAreNotBeacons_AreIgnored()
    {
        // Arrange
        var secret = GraphSecret.Generate();
        var discoveryPort = GetFreeUdpPort();
        var log = new CapturingLogger();
        using var cts = new CancellationTokenSource();
        using var genuine = new FakeBeaconListener(secret);
        using var finder = new UdpFinder(NewRequest(true), secret, [TargetName], discoveryPort, log, cts.Token);

        // Act - anything on the network can send to the discovery port
        var discovery = finder.DiscoverAsync();
        await SendToFinderAsync(discoveryPort, Encoding.UTF8.GetBytes("this is not JSON"));
        await SendToFinderAsync(discoveryPort, [0xFF, 0xFE, 0x00, 0x01]);
        await SendToFinderAsync(discoveryPort, []);
        await SendToFinderAsync(discoveryPort, Encoding.UTF8.GetBytes("[1, 2, 3]"));
        await SendToFinderAsync(discoveryPort, Encoding.UTF8.GetBytes("{\"Name\":null,\"ListenerPort\":80}"));
        await SendToFinderAsync(discoveryPort,
            Encoding.UTF8.GetBytes($"{{\"Name\":\"{TargetName}\",\"ListenerPort\":0}}"));
        await SendToFinderAsync(discoveryPort,
            Encoding.UTF8.GetBytes($"{{\"Name\":\"{TargetName}\",\"ListenerPort\":70000}}"));
        await SendBeaconAsync(discoveryPort, "another_pipeline", genuine.Port);
        await SendBeaconAsync(discoveryPort, TargetName, genuine.Port);
        var acks = await discovery.WaitAsync(TestTimeout);

        // Assert - only the genuine beacon was contacted, and only once
        Assert.Equal(Acknowledgement, Assert.Single(acks));
        Assert.Equal(1, genuine.ConnectionCount);
        Assert.Empty(log.GetMessages(LogLevel.Error));
    }

    [Fact]
    public async Task DiscoverAsync_BeaconWithDifferentSecret_IsSkippedUntilGenuineBeaconIsHeard()
    {
        // Arrange
        var secret = GraphSecret.Generate();
        var request = NewRequest(true);
        var discoveryPort = GetFreeUdpPort();
        var log = new CapturingLogger();
        using var cts = new CancellationTokenSource();
        using var impostor = new FakeBeaconListener(GraphSecret.Generate());
        using var genuine = new FakeBeaconListener(secret);
        using var finder = new UdpFinder(request, secret, [TargetName], discoveryPort, log, cts.Token);

        // Act - an impostor broadcasts the target's name, as a real beacon does several times a second
        var discovery = finder.DiscoverAsync();

        for (var i = 0; i < 5; i++)
            await SendBeaconAsync(discoveryPort, TargetName, impostor.Port);

        await SendBeaconAsync(discoveryPort, TargetName, genuine.Port);
        var acks = await discovery.WaitAsync(TestTimeout);

        // Assert - the session key went to the genuine target only
        Assert.Equal(Acknowledgement, Assert.Single(acks));
        Assert.Empty(impostor.Accepted);
        Assert.Equal(request.SessionKey, Assert.Single(genuine.Accepted).SessionKey);

        // The impostor is not contacted again on every broadcast, and is warned about once
        Assert.Equal(1, impostor.ConnectionCount);
        Assert.Single(log.GetProperties(LogLevel.Warning, FailedLogMessage));
    }

    [Fact]
    public async Task DiscoverAsync_BeaconWithoutSecret_IsNotGivenTheRequest()
    {
        // Arrange
        var secret = GraphSecret.Generate();
        var discoveryPort = GetFreeUdpPort();
        var log = new CapturingLogger();
        using var cts = new CancellationTokenSource();
        using var unprotected = new FakeBeaconListener(null);
        using var finder = new UdpFinder(NewRequest(true), secret, [TargetName], discoveryPort, log, cts.Token);

        // Act
        var discovery = finder.DiscoverAsync();
        await SendBeaconAsync(discoveryPort, TargetName, unprotected.Port);
        var isWarned = await WaitUntilAsync(() => log.GetProperties(LogLevel.Warning, FailedLogMessage).Count == 1);
        var isCompletedAfterFailure = discovery.IsCompleted;
        cts.Cancel();

        // Assert - the finder kept searching until it was cancelled, and never fell back to an unprotected link
        Assert.True(isWarned);
        Assert.False(isCompletedAfterFailure);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => discovery.WaitAsync(TestTimeout));
        Assert.Empty(unprotected.Accepted);
    }

    [Fact]
    public async Task DiscoverAsync_BeaconWhoseListenerIsGone_IsSkipped()
    {
        // Arrange
        var secret = GraphSecret.Generate();
        var discoveryPort = GetFreeUdpPort();
        var log = new CapturingLogger();
        using var cts = new CancellationTokenSource();
        using var genuine = new FakeBeaconListener(secret);
        using var finder = new UdpFinder(NewRequest(true), secret, [TargetName], discoveryPort, log, cts.Token);
        int closedPort;

        using (var closed = new FakeBeaconListener(secret))
            closedPort = closed.Port;

        // Act
        var discovery = finder.DiscoverAsync();
        await SendBeaconAsync(discoveryPort, TargetName, closedPort);
        await SendBeaconAsync(discoveryPort, TargetName, genuine.Port);
        var acks = await discovery.WaitAsync(TestTimeout);

        // Assert
        Assert.Equal(Acknowledgement, Assert.Single(acks));
        Assert.Single(log.GetProperties(LogLevel.Warning, FailedLogMessage));
    }

    private static async Task<bool> WaitUntilAsync(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow + TestTimeout;

        while (DateTime.UtcNow < deadline)
        {
            if (condition())
                return true;

            await Task.Delay(10);
        }

        return condition();
    }
}
