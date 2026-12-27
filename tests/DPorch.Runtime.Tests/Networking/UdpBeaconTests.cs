using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using DPorch.Logging;
using DPorch.Runtime.Networking;
using DPorch.Runtime.Networking.Security;
using DPorch.Runtime.Tests.TestHelpers;

namespace DPorch.Runtime.Tests.Networking;

/// <summary>
///     Tests for how UdpBeacon treats the connections made to its handshake listener. The beacon broadcasts on the
///     loopback interface only, and the tests connect to its listener directly.
/// </summary>
public class UdpBeaconTests
{
    private const string BeaconName = "target";
    private const string ListeningLogMessage =
        "UDP beacon '{BeaconName}' started broadcasting on port {DiscoveryPort} " +
        "and accepting connections on port {ListenerPort}";
    private const string RejectedLogMessage =
        "UDP beacon '{BeaconName}' rejected a connection from {Endpoint}: {Reason}";
    private const int ListenerPortPropertyIndex = 2;

    private static readonly byte[] Acknowledgement = Encoding.UTF8.GetBytes("tcp://192.168.1.20:50123");
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(10);

    private static string LoopbackInterfaceName =>
        NetworkInterface.GetAllNetworkInterfaces().First(ni =>
            ni.NetworkInterfaceType == NetworkInterfaceType.Loopback &&
            ni.OperationalStatus == OperationalStatus.Up).Name;

    private static int GetFreeUdpPort()
    {
        using var udpClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));

        return ((IPEndPoint)udpClient.Client.LocalEndPoint!).Port;
    }

    private static UdpBeacon NewBeacon(int sourceCount, byte[]? graphSecret, CapturingLogger log,
        CancellationToken cancelTkn)
    {
        return new UdpBeacon(BeaconName, Acknowledgement, sourceCount, GetFreeUdpPort(), [LoopbackInterfaceName],
            graphSecret, cancelTkn, log);
    }

    private static HandshakeRequest NewRequest(string name, bool isSecure)
    {
        return new HandshakeRequest(new InputSourcePipelineInfo(name, Guid.NewGuid()),
            isSecure ? GraphSecret.Generate() : null);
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

    private static async Task<int> GetListenerPortAsync(CapturingLogger log)
    {
        Assert.True(await WaitUntilAsync(() => log.GetProperties(LogLevel.Debug, ListeningLogMessage).Count > 0),
            "The beacon did not start listening");

        return (int)log.GetProperties(LogLevel.Debug, ListeningLogMessage)[0][ListenerPortPropertyIndex]!;
    }

    private static async Task<byte[]> ConnectAndInitiateAsync(int listenerPort, HandshakeRequest request,
        byte[]? graphSecret)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, listenerPort);
        await using var stream = client.GetStream();

        return await DiscoveryHandshake.InitiateAsync(stream, request, BeaconName, graphSecret,
            CancellationToken.None, TestTimeout);
    }

    private static int CountRejections(CapturingLogger log, LogLevel lvl)
    {
        return log.GetProperties(lvl, RejectedLogMessage).Count;
    }

    [Fact]
    public async Task DiscoverAsync_SourceWithSameSecret_ReturnsItsRequest()
    {
        // Arrange
        var secret = GraphSecret.Generate();
        var log = new CapturingLogger();
        using var cts = new CancellationTokenSource();
        using var beacon = NewBeacon(1, secret, log, cts.Token);
        var request = NewRequest("source", true);

        // Act
        var discovery = beacon.DiscoverAsync();
        var ack = await ConnectAndInitiateAsync(await GetListenerPortAsync(log), request, secret);
        var found = await discovery.WaitAsync(TestTimeout);

        // Assert
        Assert.Equal(Acknowledgement, ack);
        var accepted = Assert.Single(found);
        Assert.Equal(request.Source, accepted.Source);
        Assert.Equal(request.SessionKey, accepted.SessionKey);
        Assert.Equal(0, CountRejections(log, LogLevel.Warning));
    }

    [Fact]
    public async Task DiscoverAsync_WithoutSecret_AcceptsSourceWithoutSecret()
    {
        // Arrange
        var log = new CapturingLogger();
        using var cts = new CancellationTokenSource();
        using var beacon = NewBeacon(1, null, log, cts.Token);
        var request = NewRequest("source", false);

        // Act
        var discovery = beacon.DiscoverAsync();
        var ack = await ConnectAndInitiateAsync(await GetListenerPortAsync(log), request, null);
        var found = await discovery.WaitAsync(TestTimeout);

        // Assert
        Assert.Equal(Acknowledgement, ack);
        var accepted = Assert.Single(found);
        Assert.Equal(request.Source, accepted.Source);
        Assert.Null(accepted.SessionKey);
    }

    [Fact]
    public async Task DiscoverAsync_RejectedConnections_AreIgnoredUntilGenuineSourceConnects()
    {
        // Arrange
        var secret = GraphSecret.Generate();
        var log = new CapturingLogger();
        using var cts = new CancellationTokenSource();
        using var beacon = NewBeacon(1, secret, log, cts.Token);
        var genuine = NewRequest("genuine", true);

        // Act
        var discovery = beacon.DiscoverAsync();
        var listenerPort = await GetListenerPortAsync(log);

        // A source with a different secret
        await Assert.ThrowsAsync<HandshakeException>(() =>
            ConnectAndInitiateAsync(listenerPort, NewRequest("intruder", true), GraphSecret.Generate()));
        Assert.True(await WaitUntilAsync(() => CountRejections(log, LogLevel.Warning) == 1));

        // A source without any secret
        await Assert.ThrowsAsync<HandshakeException>(() =>
            ConnectAndInitiateAsync(listenerPort, NewRequest("intruder", false), null));
        Assert.True(await WaitUntilAsync(() => CountRejections(log, LogLevel.Warning) == 2));

        // Something that does not speak the handshake at all
        using (var client = new TcpClient())
        {
            await client.ConnectAsync(IPAddress.Loopback, listenerPort);
            await client.GetStream().WriteAsync(Encoding.UTF8.GetBytes("GET / HTTP/1.1\r\n\r\n"));
            Assert.True(await WaitUntilAsync(() => CountRejections(log, LogLevel.Warning) == 3));
        }

        // Something that connects and hangs up
        using (var client = new TcpClient())
            await client.ConnectAsync(IPAddress.Loopback, listenerPort);

        Assert.True(await WaitUntilAsync(() => CountRejections(log, LogLevel.Warning) == 4));
        Assert.False(discovery.IsCompleted);

        var ack = await ConnectAndInitiateAsync(listenerPort, genuine, secret);
        var found = await discovery.WaitAsync(TestTimeout);

        // Assert - none of the rejected connections ended discovery or were counted as a source
        Assert.Equal(Acknowledgement, ack);
        Assert.Equal(genuine.Source, Assert.Single(found).Source);
    }

    [Fact]
    public async Task DiscoverAsync_SameFailureRepeated_WarnsOnlyOnce()
    {
        // Arrange
        var secret = GraphSecret.Generate();
        var wrongSecret = GraphSecret.Generate();
        var log = new CapturingLogger();
        using var cts = new CancellationTokenSource();
        using var beacon = NewBeacon(1, secret, log, cts.Token);

        // Act - a misconfigured source keeps retrying, as UdpFinder does
        var discovery = beacon.DiscoverAsync();
        var listenerPort = await GetListenerPortAsync(log);

        for (var i = 0; i < 3; i++)
            await Assert.ThrowsAsync<HandshakeException>(() =>
                ConnectAndInitiateAsync(listenerPort, NewRequest("intruder", true), wrongSecret));

        Assert.True(await WaitUntilAsync(() =>
            CountRejections(log, LogLevel.Warning) + CountRejections(log, LogLevel.Debug) == 3));

        await ConnectAndInitiateAsync(listenerPort, NewRequest("genuine", true), secret);
        await discovery.WaitAsync(TestTimeout);

        // Assert
        Assert.Equal(1, CountRejections(log, LogLevel.Warning));
        Assert.Equal(2, CountRejections(log, LogLevel.Debug));
    }

    [Fact]
    public async Task DiscoverAsync_SameSourceTwice_CountsItOnce()
    {
        // Arrange
        var secret = GraphSecret.Generate();
        var log = new CapturingLogger();
        using var cts = new CancellationTokenSource();
        using var beacon = NewBeacon(2, secret, log, cts.Token);
        var first = NewRequest("first", true);
        var second = NewRequest("second", true);

        // Act
        var discovery = beacon.DiscoverAsync();
        var listenerPort = await GetListenerPortAsync(log);

        await ConnectAndInitiateAsync(listenerPort, first, secret);
        await ConnectAndInitiateAsync(listenerPort, first, secret);
        await Task.Delay(200);
        var isCompletedAfterDuplicate = discovery.IsCompleted;

        await ConnectAndInitiateAsync(listenerPort, second, secret);
        var found = await discovery.WaitAsync(TestTimeout);

        // Assert - two pipelines were expected, and one pipeline checking in twice is still one pipeline
        Assert.False(isCompletedAfterDuplicate);
        Assert.Equal(2, found.Count);
        Assert.Contains(found, r => r.Source == first.Source);
        Assert.Contains(found, r => r.Source == second.Source);
    }
}
