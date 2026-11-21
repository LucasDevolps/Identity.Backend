using System.Text;
using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Domain.Users;
using Microsoft.Extensions.Options;

namespace Identity.UnitTests.Security;

public sealed class TotpTests
{
    private static readonly byte[] RfcSecret = Encoding.ASCII.GetBytes("12345678901234567890");

    [Fact]
    public void Matches_rfc6238_vector_at_59_seconds() => Assert.Equal("287082", Totp.Compute(RfcSecret, 59 / 30));

    [Fact]
    public void Matches_rfc6238_vector_at_1111111109() => Assert.Equal("081804", Totp.Compute(RfcSecret, 1111111109 / 30));

    [Fact]
    public void Matches_rfc6238_vector_at_1234567890() => Assert.Equal("005924", Totp.Compute(RfcSecret, 1234567890 / 30));

    [Fact]
    public void Matches_rfc6238_vector_at_2000000000() => Assert.Equal("279037", Totp.Compute(RfcSecret, 2000000000 / 30));

    [Fact]
    public void Accepts_code_from_previous_step_within_drift()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1234567890);
        var previous = Totp.Compute(RfcSecret, Totp.TimeStepAt(now) - 1);

        Assert.True(Totp.TryVerify(RfcSecret, previous, now, 1, out var step));
        Assert.Equal(Totp.TimeStepAt(now) - 1, step);
    }

    [Fact]
    public void Rejects_code_outside_drift()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1234567890);
        var old = Totp.Compute(RfcSecret, Totp.TimeStepAt(now) - 2);

        Assert.False(Totp.TryVerify(RfcSecret, old, now, 1, out _));
    }

    [Fact]
    public void Accepts_code_with_spaces()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(59);
        Assert.True(Totp.TryVerify(RfcSecret, "287 082", now, 0, out _));
    }

    [Fact]
    public void Rejects_malformed_codes()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(59);
        Assert.False(Totp.TryVerify(RfcSecret, null, now, 1, out _));
        Assert.False(Totp.TryVerify(RfcSecret, "28708", now, 1, out _));
        Assert.False(Totp.TryVerify(RfcSecret, "28708a", now, 1, out _));
    }

    [Fact]
    public void Provisioning_uri_contains_issuer_account_and_secret()
    {
        var uri = Totp.BuildProvisioningUri("Clube Exemplo", "ana@example.com", RfcSecret);

        Assert.StartsWith("otpauth://totp/Clube%20Exemplo:ana%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", uri);
        Assert.Contains("issuer=Clube%20Exemplo", uri);
        Assert.Contains("period=30", uri);
    }

    [Fact]
    public void Generated_secret_has_160_bits() => Assert.Equal(20, Totp.GenerateSecret().Length);
}

public sealed class Base32Tests
{
    [Fact]
    public void Encodes_rfc4648_vector() => Assert.Equal("MZXW6YTBOI", Base32.Encode(Encoding.ASCII.GetBytes("foobar")));

    [Fact]
    public void Encodes_partial_block() => Assert.Equal("MY", Base32.Encode(Encoding.ASCII.GetBytes("f")));

    [Fact]
    public void Encodes_empty_input() => Assert.Equal(string.Empty, Base32.Encode([]));
}

public sealed class OpaqueTokenTests
{
    [Fact]
    public void Created_token_hashes_back_to_the_same_value()
    {
        var (value, hash) = OpaqueToken.Create();

        Assert.Equal(OpaqueToken.EncodedLength, value.Length);
        Assert.True(OpaqueToken.TryHash(value, out var again));
        Assert.Equal(hash, again);
    }

    [Fact]
    public void Tokens_are_unique() => Assert.NotEqual(OpaqueToken.Create().Value, OpaqueToken.Create().Value);

    [Fact]
    public void Rejects_null_and_wrong_length()
    {
        Assert.False(OpaqueToken.TryHash(null, out _));
        Assert.False(OpaqueToken.TryHash("abc", out _));
    }

    [Fact]
    public void Rejects_invalid_base64url_characters() => Assert.False(OpaqueToken.TryHash(new string('*', OpaqueToken.EncodedLength), out _));
}

public sealed class RecoveryCodesTests
{
    [Fact]
    public void Generates_ten_formatted_codes_stored_as_salted_hashes()
    {
        var userId = Guid.NewGuid();
        var (plain, codes) = RecoveryCodes.Generate(userId, TestClock.Start);

        Assert.Equal(RecoveryCodes.Count, plain.Count);
        Assert.All(plain, code => Assert.Matches("^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$", code));
        Assert.All(codes, code => Assert.Equal(userId, code.UserId));
        Assert.Equal(RecoveryCodes.Count, codes.Select(c => Convert.ToHexString(c.Salt)).Distinct().Count());
        Assert.True(RecoveryCodes.Matches(codes[0], RecoveryCodes.Normalize(plain[0])!));
        Assert.False(RecoveryCodes.Matches(codes[1], RecoveryCodes.Normalize(plain[0])!));
    }

    [Fact]
    public void Normalize_accepts_lowercase_and_spaces()
    {
        Assert.Equal("ABCDEFGHIJKLMNOP", RecoveryCodes.Normalize("abcd-efgh ijkl-mnop"));
        Assert.Null(RecoveryCodes.Normalize("abc"));
        Assert.Null(RecoveryCodes.Normalize(null));
    }
}

public sealed class PasswordPolicyTests
{
    private static readonly PasswordPolicy Policy = new(Options.Create(new PasswordPolicyOptions { MinLength = 12, MaxLength = 64 }));
    private static readonly EmailAddress Email = EmailAddress.Create("mariana.lima@example.com");

    [Fact]
    public void Accepts_long_passphrase() => Assert.Empty(Policy.Validate("correct horse battery staple", Email));

    [Fact]
    public void Requires_a_value() => Assert.Equal([PasswordPolicy.Required], Policy.Validate("", Email));

    [Fact]
    public void Rejects_short_password() => Assert.Contains(PasswordPolicy.TooShort, Policy.Validate("Short1!", Email));

    [Fact]
    public void Counts_unicode_code_points_for_length() => Assert.Contains(PasswordPolicy.TooShort, Policy.Validate("😀😀😀😀😀😀😀😀😀😀😀", null));

    [Fact]
    public void Rejects_password_above_maximum() => Assert.Contains(PasswordPolicy.TooLong, Policy.Validate(new string('a', 30) + new string('b', 40), null));

    [Fact]
    public void Rejects_low_variety_password() => Assert.Contains(PasswordPolicy.TooSimple, Policy.Validate("abababababababab", null));

    [Fact]
    public void Rejects_common_password() => Assert.Contains(PasswordPolicy.Common, Policy.Validate("password1234", null));

    [Fact]
    public void Rejects_password_containing_email_local_part() =>
        Assert.Contains(PasswordPolicy.ContainsEmail, Policy.Validate("my Mariana.Lima secret 2026", Email));
}
