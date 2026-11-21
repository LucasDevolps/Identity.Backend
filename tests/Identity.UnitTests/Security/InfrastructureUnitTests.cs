using Identity.Application.Abstractions;
using Identity.Infrastructure.RateLimiting;
using Identity.Infrastructure.Security;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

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

public sealed class DesignTimeFactoryTests
{
    [Fact]
    public void Design_time_factory_targets_sql_server_with_the_auth_schema()
    {
        using var context = new Identity.Infrastructure.Persistence.DesignTimeDbContextFactory().CreateDbContext([]);

        Assert.Equal("Microsoft.EntityFrameworkCore.SqlServer", context.Database.ProviderName);
        Assert.Equal(Identity.Infrastructure.Persistence.IdentityDbContext.Schema, context.Model.GetDefaultSchema());
        Assert.Equal(2, Identity.Infrastructure.Persistence.MigrationRunner.KnownMigrations().Count);
    }
}

public sealed class MemoryRateLimitStoreTests
{
    [Fact]
    public async Task Blocks_after_limit_and_recovers_after_window()
    {
        var clock = new FakeTimeProvider(TestClock.Start);
        var store = new MemoryRateLimitStore(clock);

        Assert.True((await store.HitAsync("login", "ip:a", 2, TimeSpan.FromMinutes(1), CancellationToken.None)).Allowed);
        Assert.True((await store.HitAsync("login", "ip:a", 2, TimeSpan.FromMinutes(1), CancellationToken.None)).Allowed);
        var blocked = await store.HitAsync("login", "ip:a", 2, TimeSpan.FromMinutes(1), CancellationToken.None);
        Assert.False(blocked.Allowed);
        Assert.Equal(TimeSpan.FromMinutes(1), blocked.RetryAfter);

        Assert.True((await store.HitAsync("login", "ip:b", 2, TimeSpan.FromMinutes(1), CancellationToken.None)).Allowed);
        clock.Advance(TimeSpan.FromMinutes(1));
        Assert.True((await store.HitAsync("login", "ip:a", 2, TimeSpan.FromMinutes(1), CancellationToken.None)).Allowed);
    }

    [Fact]
    public async Task Prunes_expired_partitions_when_large()
    {
        var clock = new FakeTimeProvider(TestClock.Start);
        var store = new MemoryRateLimitStore(clock);
        for (var i = 0; i < 10_001; i++)
        {
            await store.HitAsync("p", $"k{i}", 5, TimeSpan.FromSeconds(1), CancellationToken.None);
        }

        clock.Advance(TimeSpan.FromSeconds(2));
        var decision = await store.HitAsync("p", "fresh", 5, TimeSpan.FromSeconds(1), CancellationToken.None);

        Assert.True(decision.Allowed);
    }
}
