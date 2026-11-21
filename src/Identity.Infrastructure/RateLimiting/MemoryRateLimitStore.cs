using System.Collections.Concurrent;

namespace Identity.Infrastructure.RateLimiting;

public sealed class MemoryRateLimitStore(TimeProvider clock) : IRateLimitStore
{
    private readonly ConcurrentDictionary<string, RateLimitCounter> _counters = new(StringComparer.Ordinal);

    public Task<RateLimitDecision> HitAsync(string policy, string partition, int permitLimit, TimeSpan window, CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        var counter = _counters.GetOrAdd($"{policy}:{partition}", _ => new RateLimitCounter());
        int count;
        DateTimeOffset resetAt;
        lock (counter)
        {
            if (counter.ResetAt <= now)
            {
                counter.Count = 0;
                counter.ResetAt = now + window;
            }

            count = ++counter.Count;
            resetAt = counter.ResetAt;
        }

        if (_counters.Count > 10_000)
        {
            foreach (var expired in _counters.Where(pair => pair.Value.ResetAt <= now).Select(pair => pair.Key).ToList())
            {
                _counters.TryRemove(expired, out _);
            }
        }

        return Task.FromResult(new RateLimitDecision(count <= permitLimit, resetAt - now, false));
    }
}
