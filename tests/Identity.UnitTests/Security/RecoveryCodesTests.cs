using Identity.Application.Security;

namespace Identity.UnitTests.Security;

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
