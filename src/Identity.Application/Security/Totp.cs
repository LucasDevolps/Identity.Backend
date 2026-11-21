using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Identity.Application.Security;

public static class Totp
{
    public const int Digits = 6;
    public const int StepSeconds = 30;
    public const int SecretLength = 20;

    public static byte[] GenerateSecret() => RandomNumberGenerator.GetBytes(SecretLength);

    public static long TimeStepAt(DateTimeOffset instant) => instant.ToUnixTimeSeconds() / StepSeconds;

    public static string Compute(ReadOnlySpan<byte> secret, long timeStep)
    {
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, timeStep);
#pragma warning disable CA5350
        var hash = HMACSHA1.HashData(secret, counter);
#pragma warning restore CA5350
        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
        return (binary % 1_000_000).ToString("D6", CultureInfo.InvariantCulture);
    }

    public static bool TryVerify(ReadOnlySpan<byte> secret, string? code, DateTimeOffset now, int allowedDrift, out long matchedTimeStep)
    {
        matchedTimeStep = 0;
        var normalized = Normalize(code);
        if (normalized is null)
        {
            return false;
        }

        var current = TimeStepAt(now);
        var expected = Encoding.ASCII.GetBytes(normalized);
        var found = false;
        for (var drift = -allowedDrift; drift <= allowedDrift; drift++)
        {
            var candidate = Encoding.ASCII.GetBytes(Compute(secret, current + drift));
            if (CryptographicOperations.FixedTimeEquals(candidate, expected) && !found)
            {
                matchedTimeStep = current + drift;
                found = true;
            }
        }

        return found;
    }

    public static string BuildProvisioningUri(string issuer, string accountName, ReadOnlySpan<byte> secret)
    {
        var encodedIssuer = Uri.EscapeDataString(issuer);
        var label = $"{encodedIssuer}:{Uri.EscapeDataString(accountName)}";
        return $"otpauth://totp/{label}?secret={Base32.Encode(secret)}&issuer={encodedIssuer}&algorithm=SHA1&digits={Digits}&period={StepSeconds}";
    }

    private static string? Normalize(string? code)
    {
        if (string.IsNullOrWhiteSpace(code))
        {
            return null;
        }

        var compact = code.Replace(" ", string.Empty, StringComparison.Ordinal).Replace("-", string.Empty, StringComparison.Ordinal);
        return compact.Length == Digits && compact.All(char.IsAsciiDigit) ? compact : null;
    }
}
