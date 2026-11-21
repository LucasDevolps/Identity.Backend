using System.Text;
using Identity.Application.Security;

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
