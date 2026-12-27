using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using DPorch.Logging;
using DPorch.Runtime.Networking.Security;

namespace DPorch.Runtime.Networking;

/// <summary>
///     Discovers UDP beacons on the local network and collects their acknowledgement messages.
/// </summary>
/// <remarks>
///     <para>
///         Finders are used by pipelines to obtain their target's URI to send data to. Each target pipeline will
///         use a beacon to announce its presence and listener port for TCP connections. The finder listens for these beacons
///         and connects to each target's TCP listener to request an acknowledgement message containing the target's
///         unique connection URI. In exchange the finder will provide this pipeline's name and Guid to the beacon(s).
///     </para>
///     <para>
///         The exchange with a beacon is the <see cref="DiscoveryHandshake" />. A beacon that fails it, such as
///         one that does not hold the same graph secret, is logged and skipped while the finder keeps listening
///         for a genuine beacon with that name.
///     </para>
/// </remarks>
/// <param name="request">
///     What is sent to each beacon when requesting its acknowledgement: this pipeline's name and Guid and, with a
///     graph secret, its session key.
/// </param>
/// <param name="graphSecret">
///     The shared graph secret beacons must prove they hold, or <c> null </c> to accept unauthenticated beacons
///     that also run without one.
/// </param>
/// <param name="targNames">
///     Names of target beacons to discover on the network. These would be the name of the target pipelines themselves.
/// </param>
/// <param name="discoveryPort">
///     UDP port where beacons are broadcasting their presence.
/// </param>
/// <param name="log">
///     Logger for providing finder status updates.
/// </param>
public class UdpFinder(
    HandshakeRequest request,
    byte[]? graphSecret,
    string[] targNames,
    int discoveryPort,
    ILogger log,
    CancellationToken stepCancelTkn) : IDisposable
{
    const int TimeoutMinutes = 10;
    const int ConnectTimeoutSeconds = 5;
    const int FailedBeaconRetryDelaySeconds = 2;
    
    readonly List<string> _ackMsgs = [];
    
    readonly UdpClient _udpClient = new();

    bool _isDisposed;
    
    /// <summary>
    ///     Listens for UDP beacon broadcasts and collects acknowledgement messages from all target beacons.
    /// </summary>
    /// <returns>
    ///     Acknowledgement messages received from all target beacons. Contains exactly one message per target
    ///     unless timeout or cancellation occurs.
    /// </returns>
    /// <remarks>
    ///     <para>
    ///         Binds to the discovery port and listens for beacon broadcasts. For each target, waits until a
    ///         matching beacon is found, then connects via TCP to exchange identification and receive the
    ///         acknowledgement message.
    ///     </para>
    ///     <para>
    ///         Targets are discovered sequentially. The finder is automatically disposed after completion.
    ///     </para>
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    ///     Thrown if <see cref="Dispose" /> or <see cref="DiscoverAsync" /> were already called.
    /// </exception>
    public async Task<IReadOnlyList<string>> DiscoverAsync()
    {
        if (_isDisposed)
            throw new InvalidOperationException(nameof(DiscoverAsync));

        try
        {
            var udpEp = new IPEndPoint(IPAddress.Any, discoveryPort);

            _udpClient.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            _udpClient.Client.Bind(udpEp);
            log.Debug("Listening for beacons on UDP port {DiscoverPort}", discoveryPort);

            // Don't search in parallel because all beacons are required to send a message regardless
            // Time added by synchronous target discovery is negligible compared to timeout durations
            // (All of this assuming both UdpFinders and UdpBeacons are configured correctly)
            foreach (var targName in targNames)
            {
                if (stepCancelTkn.IsCancellationRequested)
                    return [];

                await DiscoverTarget(targName);
                log.Debug("Received acknowledgement from UDP beacon {Name}: {AckMsg}", targName, _ackMsgs.Last());
            }

            return _ackMsgs.AsReadOnly();
        }
        catch (OperationCanceledException)
        {
            throw; // Cancellation requested by client, abort without logging error (expected behavior)
        }
        catch (Exception ex)
        {
            log.Error(ex, "UDP finder error: {Message}", ex.Message);
            throw;
        }
        finally
        {
            Dispose();
        }
    }

    async Task DiscoverTarget(string targName)
    {
        // Beacons that failed the handshake, mapped to the earliest time they may be tried again
        var retryTimes = new Dictionary<IPEndPoint, DateTime>();

        while (!stepCancelTkn.IsCancellationRequested)
        {
            var result = await _udpClient.ReceiveAsync(stepCancelTkn);

            // Anything can arrive on the discovery port, so packets that are not beacons are ignored
            if (!TryReadBeaconInfo(result.Buffer, out var beaconInfo) || beaconInfo.Name != targName)
                continue;

            var beaconEp = new IPEndPoint(result.RemoteEndPoint.Address, beaconInfo.ListenerPort);
            var isFirstAttempt = !retryTimes.TryGetValue(beaconEp, out var retryTime);

            // A beacon broadcasts several times a second, so a failing one is not retried on every broadcast
            if (!isFirstAttempt && DateTime.UtcNow < retryTime)
                continue;

            if (await TryRequestAcknowledgement(beaconEp, targName, isFirstAttempt))
                return;

            retryTimes[beaconEp] = DateTime.UtcNow.AddSeconds(FailedBeaconRetryDelaySeconds);
        }
    }

    static bool TryReadBeaconInfo(byte[] udpMsg, out BeaconInfo beaconInfo)
    {
        beaconInfo = default;

        try
        {
            // Expecting JSON containing name of beacon & port of its TCPListener (serialized BeaconInfo)
            beaconInfo = JsonSerializer.Deserialize<BeaconInfo>(udpMsg);
        }
        catch (JsonException)
        {
            return false;
        }

        return beaconInfo.Name != null &&
               beaconInfo.ListenerPort is > IPEndPoint.MinPort and <= IPEndPoint.MaxPort;
    }

    async Task<bool> TryRequestAcknowledgement(IPEndPoint beaconEp, string targName, bool isFirstAttempt)
    {
        string failureReason;

        try
        {
            using var msgSenderClient = new TcpClient();
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(stepCancelTkn);

            connectCts.CancelAfter(TimeSpan.FromSeconds(ConnectTimeoutSeconds));
            await msgSenderClient.ConnectAsync(beaconEp, connectCts.Token);

            await using var stream = msgSenderClient.GetStream();

            // Proves this pipeline may send to the target and that the answer really comes from the target
            var ackMsg = await DiscoveryHandshake.InitiateAsync(stream, request, targName, graphSecret,
                stepCancelTkn);

            _ackMsgs.Add(Encoding.UTF8.GetString(ackMsg));

            return true;
        }
        catch (HandshakeException ex)
        {
            failureReason = ex.Message;
        }
        catch (SocketException ex)
        {
            failureReason = $"could not connect ({ex.Message})";
        }
        catch (OperationCanceledException) when (!stepCancelTkn.IsCancellationRequested)
        {
            failureReason = "could not connect in time";
        }

        // Anyone on the network can broadcast a beacon with this name, so keep looking for the genuine one
        if (isFirstAttempt)
            log.Warn("Handshake with a beacon named {Name} at {Endpoint} failed: {Reason}. Still searching",
                targName, beaconEp, failureReason);
        else
            log.Debug("Handshake with a beacon named {Name} at {Endpoint} failed again: {Reason}", targName,
                beaconEp, failureReason);

        return false;
    }

    public void Dispose()
    {
        if (_isDisposed)
            return;

        _isDisposed = true;
        _udpClient.Client.Close();
        _udpClient.Client.Dispose();
        _udpClient.Close();
        _udpClient.Dispose();
    }
}