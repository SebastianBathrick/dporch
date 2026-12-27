using System.Collections.Immutable;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using DPorch.Logging;
using DPorch.Runtime.Networking.Security;

namespace DPorch.Runtime.Networking;

// TODO: Add better timeout logic
/// <summary>
///     Broadcasts UDP beacon messages and runs the discovery handshake with each <see cref="UdpFinder" /> that
///     connects over TCP, until the required number of finders are accepted or cancellation is requested.
/// </summary>
/// <param name="beaconName"> The unique identifier for this beacon used in discovery messages. </param>
/// <param name="ackMsg"> The acknowledgement message sent back to finders upon successful connection. </param>
/// <param name="reqFinderCount">
///     The required number of unique finder connections to collect before completing discovery.
/// </param>
/// <param name="discoveryPort"> The UDP port used for broadcasting beacon discovery messages. </param>
/// <param name="outNetIfaces"> The network interface names to use for broadcasting. </param>
/// <param name="graphSecret">
///     The shared graph secret finders must prove they hold, or <c> null </c> to accept unauthenticated finders
///     that also run without one.
/// </param>
/// <param name="stepCancelTkn"> Cancellation token to stop discovery operations. </param>
/// <param name="log"> The logger used for diagnostic output. </param>
public class UdpBeacon(
    string beaconName,
    byte[] ackMsg,
    int reqFinderCount,
    int discoveryPort,
    string[] outNetIfaces,
    byte[]? graphSecret,
    CancellationToken stepCancelTkn,
    ILogger log) : IDisposable
{
    #region Constants

    const int UdpMessageIntervalMs = 250;
    const int TimeoutMinutes = 10;

    #endregion

    #region Fields

    readonly string _beaconName = beaconName;
    readonly int _reqFinderCount = reqFinderCount;
    readonly byte[] _ackMsg = ackMsg;
    readonly Dictionary<Guid, HandshakeRequest> _finderMap = [];
    readonly HashSet<string> _warnedRejections = [];
    Exception? _loopTaskEx;
    bool _isDisposed;

    #endregion

    #region Client API
    
    /// <summary>
    ///     Broadcasts UDP messages and collects handshake requests from <see cref="UdpFinder" /> instances until
    ///     the required number of unique finders is reached or cancellation is requested.
    /// </summary>
    /// <returns>
    ///     The handshake request of each accepted finder. Contains exactly <c>reqFinderCount</c> requests
    ///     on success, or fewer if cancelled.
    /// </returns>
    /// <remarks>
    ///     <para>
    ///         Not thread-safe - call once per instance. The beacon is automatically disposed after completion.
    ///     </para>
    ///     <para>
    ///         A connection whose handshake fails (wrong or missing graph secret, malformed or stalled peer) is
    ///         logged and ignored, so it neither counts as a finder nor stops discovery.
    ///     </para>
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    ///     Thrown when beacon is already disposed.
    /// </exception>
    /// <exception cref="TaskCanceledException">
    ///     Thrown when cancellation is requested via the cancellation token.
    /// </exception>
    /// <exception cref="AggregateException">
    ///     Thrown when errors occur in both the discovery loop and background messaging thread.
    /// </exception>
    public async Task<IReadOnlyList<HandshakeRequest>> DiscoverAsync()
    {
        if (_isDisposed)
            throw new InvalidOperationException("UDP Beacon disposed");

        if (stepCancelTkn.IsCancellationRequested)
            throw new TaskCanceledException("UDP Beacon discovery cancelled before starting");
        
        Task? loopTask = null;
        Exception? thisFuncEx = null;
        var cts = new CancellationTokenSource();

        try
        {
            /* The UDP clients send messages on a select number of network interfaces while the TCP listener listens for client
             activity on all interfaces.*/
            using var listener = new TcpListener(IPAddress.Any, 0);
            listener.Start();

            // Start sending messages on network interfaces with the listener's port
            var listenerPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            var beaconInfoBytes = GetBeaconInfoBytes(_beaconName, listenerPort);
            loopTask = Task.Run(() => UdpMessagingLoop(_beaconName, beaconInfoBytes, cts.Token));

            log.Debug(
                "UDP beacon '{BeaconName}' started broadcasting on port {DiscoveryPort} " +
                "and accepting connections on port {ListenerPort}", _beaconName, discoveryPort, listenerPort);

            // While unique connection count has not been reached and  
            while (_finderMap.Count < _reqFinderCount)
            {
                if (_loopTaskEx != null)
                    throw new AggregateException("Error occurred in UDP messaging loop", _loopTaskEx);
                
                if (stepCancelTkn.IsCancellationRequested)
                    throw new TaskCanceledException("UDP Beacon discovery cancelled during operation");

                // Get the finder TCP client object that connected to the listener
                // This will throw a TaskCanceledException if there's a cancellation is requested
                var (finderClient, finderEp) = await GetFinderTcpClient(listener);

                if (finderClient != null && finderEp != null)
                {
                    // Only a finder that completes the handshake learns the acknowledgement and counts as found
                    var request = await TryGetHandshakeRequest(finderClient, finderEp);

                    if (request != null)
                    {
                        // A finder that missed the acknowledgement retries with the same Guid, so replace it
                        _finderMap[request.Source.Guid] = request;

                        log.Trace("Found by UDP finder of pipeline {Name} with socket bound to {Endpoint}",
                            request.Source.Name, finderEp);
                    }
                }

                finderClient?.Close();
                finderClient?.Dispose();
            }

            // Stop broadcasting and listening once we have all connections
            listener.Stop();
        }
        catch (OperationCanceledException ex)
        {
            log.Trace("UDP beacon '{BeaconName}' discovery cancelled exception: {Message}", _beaconName, ex.Message);
        }
        catch (Exception ex)
        {
            thisFuncEx = ex;
        }
        finally
        {
            cts.Cancel();
            
            // Wait until the loop on the thread pool stops and throw if it had an exception
            if (loopTask != null)
                await loopTask;

            Dispose();
            ThrowIfAggregateException(thisFuncEx);
        }

        return _finderMap.Values.ToImmutableList();
    }

    async Task UdpMessagingLoop(string selfName, byte[] beaconInfoBytes, CancellationToken taskCancelTkn)
    {
        var clientEpPairs = new List<(UdpClient client, IPEndPoint ep)>();

        try
        {
            clientEpPairs = GetUdpClientsAndEndpoints();

            while (!stepCancelTkn.IsCancellationRequested && !taskCancelTkn.IsCancellationRequested)
            {
                foreach (var (client, ep) in clientEpPairs)
                    await client.SendAsync(beaconInfoBytes, beaconInfoBytes.Length, ep).WaitAsync(stepCancelTkn);

                await Task.Delay(UdpMessageIntervalMs, stepCancelTkn);
            }
        }
        // Thrown if cancellation occurs during Task.Delay or SendAsync so ignore
        catch (TaskCanceledException)
        {
        }
        catch (Exception ex)
        {
            _loopTaskEx = ex;
        }
        finally
        {
            foreach (var (client, _) in clientEpPairs)
                client.Dispose();
        }
    }
    
    #endregion
    
    #region Get Finders Helpers

    static byte[] GetBeaconInfoBytes(string selfName, int ackPort)
    {
        var info = new BeaconInfo(selfName, ackPort);
        var json = JsonSerializer.Serialize(info);
        return Encoding.UTF8.GetBytes(json);
    }

    async Task<(TcpClient client, string? ep)> GetFinderTcpClient(TcpListener listener)
    {
        // TODO: Allow user preferences to define a timeout for pipeline discovery
        var client = await listener.AcceptTcpClientAsync(stepCancelTkn);

        if (stepCancelTkn.IsCancellationRequested)
            throw new TaskCanceledException("UDP Beacon discovery cancelled during TCP client acceptance");

        var ep = client.Client.RemoteEndPoint?.ToString();
        return (client, ep);
    }

    async Task<HandshakeRequest?> TryGetHandshakeRequest(TcpClient finderClient, string finderEp)
    {
        // Read now, because the socket is already disposed of by the time a failed handshake is handled
        var finderAddr = (finderClient.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString() ?? finderEp;

        try
        {
            await using var stream = finderClient.GetStream();

            // The acknowledgement is only sent to a finder that passes the handshake
            return await DiscoveryHandshake.RespondAsync(stream, _beaconName, _ackMsg, graphSecret, stepCancelTkn);
        }
        catch (HandshakeException ex)
        {
            // Anyone on the network can connect, so a failed handshake must not end discovery
            // A finder retries every few seconds, so each machine is only warned about once per reason
            var lvl = _warnedRejections.Add($"{finderAddr}|{ex.Message}") ? LogLevel.Warning : LogLevel.Debug;

            log.Write(lvl, "UDP beacon '{BeaconName}' rejected a connection from {Endpoint}: {Reason}", _beaconName,
                finderEp, ex.Message);

            return null;
        }
    }

    void ThrowIfAggregateException(Exception? thisFuncEx)
    {
        var ex = new List<Exception>();

        if (thisFuncEx != null)
            ex.Add(thisFuncEx);
        if (_loopTaskEx != null)
            ex.Add(_loopTaskEx);

        if (ex.Count != 0)
            throw new AggregateException(nameof(DiscoverAsync), ex);
    }

    #endregion

    #region Messaging Loop Helpers

    List<(UdpClient client, IPEndPoint ep)> GetUdpClientsAndEndpoints()
    {
        var netInterfaces = GetOutInterfaces();
        var udpList = new List<(UdpClient client, IPEndPoint ep)>();


        foreach (var netInterface in netInterfaces)
        {
            // Skip interfaces that aren't operational
            if (netInterface.OperationalStatus != OperationalStatus.Up)
            {
                log.Warn("Skipping interface '{InterfaceName}' - not operational (status: {Status})", netInterface.Name,
                    netInterface.OperationalStatus);
                continue;
            }

            try
            {
                var ipv4 = GetIPv4Address(netInterface);
                var subnetMask = GetSubnetMask(netInterface);
                var broadcastIp = GetBroadcastIp(ipv4, subnetMask);

                var udpClient = new UdpClient();
                udpClient.Client.Bind(new IPEndPoint(ipv4, 0));
                udpClient.EnableBroadcast = true;

                var udpEndpoint = new IPEndPoint(broadcastIp, discoveryPort);
                udpList.Add((udpClient, udpEndpoint));
                log.Debug("Using interface '{InterfaceName}' with broadcast IP {BroadcastIp}", netInterface.Name,
                    broadcastIp);
            }
            catch (SocketException ex)
            {
                log.Warn("Skipping interface '{InterfaceName}' - failed to bind: {Message}", netInterface.Name,
                    ex.Message);
            }
        }

        if (udpList.Count == 0)
            throw new InvalidOperationException("No usable network interfaces found for UDP broadcast.");

        return udpList;
    }

    public NetworkInterface[] GetOutInterfaces()
    {
        return NetworkInterface.GetAllNetworkInterfaces().Where(ni => outNetIfaces.Contains(ni.Name)).ToArray();
    }

    static IPAddress GetSubnetMask(NetworkInterface netInterface)
    {
        var addrs = netInterface.GetIPProperties().UnicastAddresses
            .Where(x => x.Address.AddressFamily == AddressFamily.InterNetwork);

        if (addrs.Any())
            return addrs.First().IPv4Mask;

        throw new InvalidOperationException($"No IPv4 address found for interface: {netInterface.Name}");
    }

    static IPAddress GetIPv4Address(NetworkInterface @interface)
    {
        var ips = @interface.GetIPProperties().UnicastAddresses;

        foreach (var ip in ips)
            if (ip.Address.AddressFamily == AddressFamily.InterNetwork)
                return ip.Address;

        throw new InvalidOperationException($"No IPv4 address found on interface '{@interface.Name}'");
    }

    static IPAddress GetBroadcastIp(IPAddress ipv4, IPAddress subnetMask)
    {
        var ip = ipv4.GetAddressBytes();
        var mask = subnetMask.GetAddressBytes();

        if (ip.Length != mask.Length)
            throw new InvalidOperationException("IP address and subnet mask length mismatch");

        // NOTE: This DOES support different subnet mask lengths (e.g., /24, /16)
        var broadcast = new byte[ip.Length];
        for (var i = 0; i < ip.Length; i++)
            broadcast[i] = (byte)(ip[i] | ~mask[i]);

        return new IPAddress(broadcast);
    }

    #endregion

    #region Disposal

    public void Dispose()
    {
        if (_isDisposed)
            return;

        _isDisposed = true;
    }
    
    #endregion
}