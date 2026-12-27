using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace DPorch.Runtime.Tests.TestHelpers;

/// <summary>
///     A connected pair of TCP streams on the loopback address, standing in for the connection between a source
///     pipeline (initiator) and a target pipeline's handshake listener (responder).
/// </summary>
public sealed class LoopbackConnection : IDisposable
{
    private const int FrameLengthSize = sizeof(int);

    private readonly TcpClient _initiator;
    private readonly TcpClient _responder;

    private LoopbackConnection(TcpClient initiator, TcpClient responder)
    {
        _initiator = initiator;
        _responder = responder;
        InitiatorStream = initiator.GetStream();
        ResponderStream = responder.GetStream();
    }

    public NetworkStream InitiatorStream { get; }
    public NetworkStream ResponderStream { get; }

    public static async Task<LoopbackConnection> CreateAsync()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var initiator = new TcpClient();
            var acceptTask = listener.AcceptTcpClientAsync();

            await initiator.ConnectAsync(IPAddress.Loopback, port);

            return new LoopbackConnection(initiator, await acceptTask);
        }
        finally
        {
            listener.Stop();
        }
    }

    public void CloseInitiator()
    {
        _initiator.Close();
    }

    public void CloseResponder()
    {
        _responder.Close();
    }

    public void Dispose()
    {
        CloseInitiator();
        CloseResponder();
    }

    /// <summary>
    ///     Writes a frame the way the discovery handshake does: a 4-byte big-endian length, then the content.
    /// </summary>
    public static async Task WriteFrameAsync(Stream stream, byte[] frame)
    {
        var buffer = new byte[FrameLengthSize + frame.Length];

        BinaryPrimitives.WriteInt32BigEndian(buffer, frame.Length);
        frame.CopyTo(buffer, FrameLengthSize);

        await stream.WriteAsync(buffer);
        await stream.FlushAsync();
    }

    /// <summary>
    ///     Reads one length-prefixed frame.
    /// </summary>
    public static async Task<byte[]> ReadFrameAsync(Stream stream)
    {
        var lengthBuffer = new byte[FrameLengthSize];
        await stream.ReadExactlyAsync(lengthBuffer);

        var frame = new byte[BinaryPrimitives.ReadInt32BigEndian(lengthBuffer)];
        await stream.ReadExactlyAsync(frame);

        return frame;
    }
}
