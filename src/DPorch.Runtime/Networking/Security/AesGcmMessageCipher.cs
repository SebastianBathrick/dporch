using System.Buffers.Binary;
using System.Security.Cryptography;

namespace DPorch.Runtime.Networking.Security;

/// <summary>
///     Encrypts and authenticates message bodies with AES-256-GCM, using the message counter as the nonce.
/// </summary>
/// <remarks>
///     The nonce is only unique while the key is used by a single sender session whose counter never repeats, so
///     a key must never be reused across sessions.
/// </remarks>
sealed class AesGcmMessageCipher : IMessageCipher
{
    #region Constants

    public const byte CipherVersion = 2;
    public const int KeySizeInBytes = 32;
    public const int TagSizeInBytes = 16;

    const int NonceSizeInBytes = 12;
    const int NonceCounterOffset = NonceSizeInBytes - sizeof(ulong);

    #endregion

    readonly AesGcm _aes;

    public AesGcmMessageCipher(ReadOnlySpan<byte> sessionKey)
    {
        if (sessionKey.Length != KeySizeInBytes)
            throw new ArgumentException($"A session key must be {KeySizeInBytes} bytes long", nameof(sessionKey));

        _aes = new AesGcm(sessionKey, TagSizeInBytes);
    }

    /// <inheritdoc />
    public byte Version => CipherVersion;

    /// <inheritdoc />
    public int GetSealedSize(int plaintextSize)
    {
        return plaintextSize + TagSizeInBytes;
    }

    /// <inheritdoc />
    public void Seal(ulong counter, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData,
        Span<byte> destination)
    {
        if (destination.Length != GetSealedSize(plaintext.Length))
            throw new ArgumentException("Destination size does not match the sealed size", nameof(destination));

        Span<byte> nonce = stackalloc byte[NonceSizeInBytes];
        WriteNonce(counter, nonce);

        // Sealed body layout: ciphertext followed by the authentication tag
        var ciphertext = destination[..plaintext.Length];
        var tag = destination[plaintext.Length..];

        _aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
    }

    /// <inheritdoc />
    public bool TryOpen(ulong counter, ReadOnlySpan<byte> sealedBody, ReadOnlySpan<byte> associatedData,
        out byte[] plaintext)
    {
        plaintext = [];

        if (sealedBody.Length < TagSizeInBytes)
            return false;

        Span<byte> nonce = stackalloc byte[NonceSizeInBytes];
        WriteNonce(counter, nonce);

        var ciphertextSize = sealedBody.Length - TagSizeInBytes;
        var ciphertext = sealedBody[..ciphertextSize];
        var tag = sealedBody[ciphertextSize..];
        var result = new byte[ciphertextSize];

        try
        {
            _aes.Decrypt(nonce, ciphertext, tag, result, associatedData);
        }
        catch (CryptographicException)
        {
            // Wrong key, or the body, counter or associated data were altered
            return false;
        }

        plaintext = result;

        return true;
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _aes.Dispose();
    }

    static void WriteNonce(ulong counter, Span<byte> nonce)
    {
        nonce.Clear();
        BinaryPrimitives.WriteUInt64BigEndian(nonce[NonceCounterOffset..], counter);
    }
}
