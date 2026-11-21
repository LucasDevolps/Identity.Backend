using Identity.Domain;
using Identity.Domain.Users;

namespace Identity.UnitTests.Domain;

public sealed class EmailAddressTests
{
    [Fact]
    public void Valid_address_is_trimmed_and_normalized()
    {
        var email = EmailAddress.Create("  Ana.Souza@Example.com ");

        Assert.Equal("Ana.Souza@Example.com", email.Value);
        Assert.Equal("ANA.SOUZA@EXAMPLE.COM", email.Normalized);
        Assert.Equal("Ana.Souza", email.LocalPart);
        Assert.Equal(email.Value, email.ToString());
    }

    [Fact]
    public void Address_without_at_sign_is_rejected() => Assert.False(EmailAddress.TryCreate("ana.example.com", out _));

    [Fact]
    public void Address_with_two_at_signs_is_rejected() => Assert.False(EmailAddress.TryCreate("ana@@example.com", out _));

    [Fact]
    public void Address_without_domain_dot_is_rejected() => Assert.False(EmailAddress.TryCreate("ana@localhost", out _));

    [Fact]
    public void Address_with_consecutive_dots_in_domain_is_rejected() => Assert.False(EmailAddress.TryCreate("ana@example..com", out _));

    [Fact]
    public void Address_with_inner_whitespace_is_rejected() => Assert.False(EmailAddress.TryCreate("ana souza@example.com", out _));

    [Fact]
    public void Address_longer_than_limit_is_rejected() => Assert.False(EmailAddress.TryCreate(new string('a', 250) + "@x.com", out _));

    [Fact]
    public void Empty_address_is_rejected() => Assert.False(EmailAddress.TryCreate(" ", out _));

    [Fact]
    public void Create_throws_domain_exception_for_invalid_address()
    {
        var exception = Assert.Throws<DomainException>(() => EmailAddress.Create("invalid"));
        Assert.Equal("invalid_email", exception.Code);
    }

    [Fact]
    public void Normalize_uppercases_and_trims() => Assert.Equal("A@B.CO", EmailAddress.Normalize(" a@b.co "));
}
