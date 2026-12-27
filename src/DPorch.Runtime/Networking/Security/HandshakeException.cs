namespace DPorch.Runtime.Networking.Security;

/// <summary>
///     Thrown when a discovery handshake with another pipeline cannot be completed, for example because the two
///     pipelines do not share the same graph secret.
/// </summary>
/// <remarks>
///     The message is written as a reason that can follow "handshake failed:" in a log entry.
/// </remarks>
public sealed class HandshakeException : Exception
{
    public HandshakeException(string reason) : base(reason)
    {
    }

    public HandshakeException(string reason, Exception innerException) : base(reason, innerException)
    {
    }
}
