using Identity.Infrastructure.RateLimiting;
using Microsoft.Extensions.Time.Testing;

namespace Identity.UnitTests.Security;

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
