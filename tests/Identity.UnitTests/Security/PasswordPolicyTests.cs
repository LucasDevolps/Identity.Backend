using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Domain.Users;
using Microsoft.Extensions.Options;

namespace Identity.UnitTests.Security;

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
