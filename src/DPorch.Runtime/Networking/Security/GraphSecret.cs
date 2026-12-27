using System.Security.Cryptography;

namespace DPorch.Runtime.Networking.Security;

/// <summary>
///     Creates and parses graph secrets: the random key every pipeline in a graph must share to be allowed to
///     join it.
/// </summary>
/// <remarks>
///     A graph secret is never sent over the network. It only authenticates the discovery handshake, during which
///     each sender hands over a separate, short-lived key for its messages.
/// </remarks>
public static class GraphSecret
{
    /// <summary>
    ///     The exact size of a graph secret in bytes.
    /// </summary>
    public const int SizeInBytes = 32;

    /// <summary>
    ///     Generates a new graph secret from the operating system's cryptographic random number generator.
    /// </summary>
    /// <returns> A new <see cref="SizeInBytes" /> byte secret. </returns>
    public static byte[] Generate()
    {
        return RandomNumberGenerator.GetBytes(SizeInBytes);
    }

    /// <summary>
    ///     Converts a graph secret to the text form users copy between machines.
    /// </summary>
    /// <param name="secret"> The secret to convert. Must be <see cref="SizeInBytes" /> bytes long. </param>
    /// <returns> The Base64 text form of <paramref name="secret" />. </returns>
    /// <exception cref="ArgumentException"> Thrown if <paramref name="secret" /> has the wrong size. </exception>
    public static string ToText(byte[] secret)
    {
        if (secret.Length != SizeInBytes)
            throw new ArgumentException($"A graph secret must be {SizeInBytes} bytes long", nameof(secret));

        return Convert.ToBase64String(secret);
    }

    /// <summary>
    ///     Parses the text form of a graph secret.
    /// </summary>
    /// <param name="text"> The Base64 text to parse. Surrounding whitespace is ignored. </param>
    /// <param name="secret"> The parsed secret, or an empty array if parsing failed. </param>
    /// <returns>
    ///     <c> true </c> if <paramref name="text" /> is valid Base64 that decodes to exactly
    ///     <see cref="SizeInBytes" /> bytes; otherwise, <c> false </c>.
    /// </returns>
    public static bool TryParse(string? text, out byte[] secret)
    {
        secret = [];

        if (string.IsNullOrWhiteSpace(text))
            return false;

        var trimmed = text.Trim();

        // Base64 never decodes to more bytes than it has characters
        var buffer = new byte[trimmed.Length];

        if (!Convert.TryFromBase64String(trimmed, buffer, out var written) || written != SizeInBytes)
        {
            CryptographicOperations.ZeroMemory(buffer);

            return false;
        }

        secret = buffer[..SizeInBytes];
        CryptographicOperations.ZeroMemory(buffer);

        return true;
    }
}
