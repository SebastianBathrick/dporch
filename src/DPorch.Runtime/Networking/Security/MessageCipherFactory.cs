namespace DPorch.Runtime.Networking.Security;

/// <summary>
///     Selects the <see cref="IMessageCipher" /> for a sender session.
/// </summary>
static class MessageCipherFactory
{
    /// <summary>
    ///     Creates the cipher for a sender session.
    /// </summary>
    /// <param name="sessionKey">
    ///     The sender's session key, or <c> null </c> when the pipelines run without a graph secret.
    /// </param>
    /// <returns>
    ///     An encrypting cipher when <paramref name="sessionKey" /> is provided; otherwise a pass-through cipher.
    /// </returns>
    public static IMessageCipher Create(byte[]? sessionKey)
    {
        return sessionKey == null ? new PlaintextMessageCipher() : new AesGcmMessageCipher(sessionKey);
    }
}
