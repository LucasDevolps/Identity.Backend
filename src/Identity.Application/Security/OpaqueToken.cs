using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace Identity.Application.Security;

public static class OpaqueToken
{
    public const int ByteLength = 32;
    public const int EncodedLength = 43;

    public static (string Value, byte[] Hash) Create()
    {
        var bytes = RandomNumberGenerator.GetBytes(ByteLength);
        return (Base64Url.EncodeToString(bytes), SHA256.HashData(bytes));
    }

    public static bool TryHash(string? value, [NotNullWhen(true)] out byte[]? hash)
    {
        hash = null;
        if (value is null || value.Length != EncodedLength || !Base64Url.IsValid(value))
        {
            return false;
        }

        var buffer = new byte[ByteLength + 2];
        if (!Base64Url.TryDecodeFromChars(value, buffer, out var written) || written != ByteLength)
        {
            return false;
        }

        hash = SHA256.HashData(buffer.AsSpan(0, ByteLength));
        return true;
    }
}
