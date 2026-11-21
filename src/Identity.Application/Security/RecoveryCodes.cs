using System.Security.Cryptography;
using System.Text;
using Identity.Domain.Users;

namespace Identity.Application.Security;

public static class RecoveryCodes
{
    public const int Count = 10;
    private const int CodeBytes = 10;
    private const int SaltBytes = 16;

    public static (IReadOnlyList<string> PlainCodes, IReadOnlyList<RecoveryCode> Codes) Generate(Guid userId, DateTimeOffset now)
    {
        var plain = new List<string>(Count);
        var codes = new List<RecoveryCode>(Count);
        for (var i = 0; i < Count; i++)
        {
            var raw = Base32.Encode(RandomNumberGenerator.GetBytes(CodeBytes));
            plain.Add(string.Join('-', raw.Chunk(4).Select(chunk => new string(chunk))));
            var salt = RandomNumberGenerator.GetBytes(SaltBytes);
            codes.Add(RecoveryCode.Create(userId, salt, ComputeHash(salt, raw), now));
        }

        return (plain, codes);
    }

    public static string? Normalize(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return null;
        }

        var compact = new string(input.Where(c => c != '-' && !char.IsWhiteSpace(c)).ToArray()).ToUpperInvariant();
        return compact.Length == 16 ? compact : null;
    }

    public static bool Matches(RecoveryCode code, string normalized)
    {
        ArgumentNullException.ThrowIfNull(code);
        return CryptographicOperations.FixedTimeEquals(ComputeHash(code.Salt, normalized), code.Hash);
    }

    private static byte[] ComputeHash(byte[] salt, string normalized)
    {
        var text = Encoding.UTF8.GetBytes(normalized);
        var buffer = new byte[salt.Length + text.Length];
        salt.CopyTo(buffer, 0);
        text.CopyTo(buffer, salt.Length);
        return SHA256.HashData(buffer);
    }
}
