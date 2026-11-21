using Identity.Application.Abstractions;
using Identity.Infrastructure.Security;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace Identity.UnitTests.Security;

public sealed class PasswordHashingTests
{
    private readonly PasswordHashing _hashing = new(Options.Create(new PasswordHashingOptions { Iterations = 120_000 }));

    [Fact]
    public void Hash_verifies_with_the_same_password()
    {
        var hash = _hashing.Hash("a long and unique passphrase");

        Assert.Equal(PasswordCheck.Success, _hashing.Verify(hash, "a long and unique passphrase"));
        Assert.Equal(PasswordCheck.Failed, _hashing.Verify(hash, "another passphrase"));
    }

    [Fact]
    public void Hash_with_fewer_iterations_requests_rehash()
    {
        var weaker = new PasswordHasher<Identity.Domain.Users.User>(Options.Create(new PasswordHasherOptions { IterationCount = 100_000 }));
        var hash = weaker.HashPassword(null!, "a long and unique passphrase");

        Assert.Equal(PasswordCheck.SuccessRehashNeeded, _hashing.Verify(hash, "a long and unique passphrase"));
    }

    [Fact]
    public void Malformed_or_empty_hash_fails()
    {
        Assert.Equal(PasswordCheck.Failed, _hashing.Verify("not-base64!", "x"));
        Assert.Equal(PasswordCheck.Failed, _hashing.Verify(string.Empty, "x"));
        Assert.Equal(PasswordCheck.Failed, _hashing.Verify(_hashing.Hash("abc"), string.Empty));
    }

    [Fact]
    public void Dummy_verification_does_not_throw()
    {
        _hashing.VerifyAgainstDummy("anything");
        _hashing.VerifyAgainstDummy(null!);
    }
}
