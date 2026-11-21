using Identity.Application.Security;

namespace Identity.UnitTests.Security;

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
