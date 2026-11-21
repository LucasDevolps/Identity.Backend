using System.Collections.Concurrent;
using Identity.Infrastructure.Telemetry;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace Identity.Infrastructure.RateLimiting;

public enum RedisFailureMode
{
    LocalFallback,
    FailClosed,
    FailOpen,
}

public sealed class RateLimitPolicyOptions
{
    public int PermitLimit { get; set; }

    public int WindowSeconds { get; set; }
}

public sealed class RateLimitingOptions
{
    public const string SectionName = "RateLimiting";

    public bool Enabled { get; set; } = true;

    public RedisFailureMode RedisFailureMode { get; set; } = RedisFailureMode.LocalFallback;

    public Dictionary<string, RateLimitPolicyOptions> Policies { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public static class RateLimitPolicies
{
    public const string Login = "login";
    public const string Mfa = "mfa";
    public const string Refresh = "refresh";
    public const string PasswordForgot = "password-forgot";
    public const string PasswordReset = "password-reset";
    public const string PasswordChange = "password-change";

    public static readonly IReadOnlyDictionary<string, (int PermitLimit, int WindowSeconds)> Defaults =
        new Dictionary<string, (int, int)>(StringComparer.OrdinalIgnoreCase)
        {
            [Login] = (10, 60),
            [Mfa] = (10, 60),
            [Refresh] = (60, 60),
            [PasswordForgot] = (5, 900),
            [PasswordReset] = (10, 900),
            [PasswordChange] = (5, 900),
        };
}

public sealed record RateLimitDecision(bool Allowed, TimeSpan RetryAfter, bool StoreUnavailable);

public interface IRateLimitStore
{
    Task<RateLimitDecision> HitAsync(string policy, string partition, int permitLimit, TimeSpan window, CancellationToken cancellationToken);
}

public sealed class MemoryRateLimitStore(TimeProvider clock) : IRateLimitStore
{
    private readonly ConcurrentDictionary<string, Counter> _counters = new(StringComparer.Ordinal);

    public Task<RateLimitDecision> HitAsync(string policy, string partition, int permitLimit, TimeSpan window, CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        var counter = _counters.GetOrAdd($"{policy}:{partition}", _ => new Counter());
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

    private sealed class Counter
    {
        public int Count { get; set; }

        public DateTimeOffset ResetAt { get; set; }
    }
}

public sealed class RedisRateLimitStore(
    IConnectionMultiplexer redis,
    MemoryRateLimitStore fallback,
    IOptions<RateLimitingOptions> options,
    IOptions<Security.DeploymentOptions> deployment,
    IdentityTelemetry telemetry,
    ILogger<RedisRateLimitStore> logger) : IRateLimitStore
{
    private const string Script = """
        local current = redis.call('INCR', KEYS[1])
        if current == 1 then
          redis.call('PEXPIRE', KEYS[1], ARGV[1])
        end
        local ttl = redis.call('PTTL', KEYS[1])
        if ttl < 0 then
          redis.call('PEXPIRE', KEYS[1], ARGV[1])
          ttl = tonumber(ARGV[1])
        end
        return { current, ttl }
        """;

    public async Task<RateLimitDecision> HitAsync(string policy, string partition, int permitLimit, TimeSpan window, CancellationToken cancellationToken)
    {
        var key = new RedisKey($"identity:{deployment.Value.Id}:rl:{policy}:{partition}");
        try
        {
            var result = (RedisResult[])(await redis.GetDatabase().ScriptEvaluateAsync(Script, [key], [(long)window.TotalMilliseconds]))!;
            var count = (long)result[0];
            var ttl = TimeSpan.FromMilliseconds((long)result[1]);
            return new RateLimitDecision(count <= permitLimit, ttl, false);
        }
        catch (Exception exception) when (exception is RedisException or TimeoutException or ObjectDisposedException)
        {
            telemetry.RateLimitStoreFailure(policy);
            logger.LogWarning("Redis rate limit store unavailable ({ExceptionType}); applying {FailureMode}.", exception.GetType().Name, options.Value.RedisFailureMode);
            return options.Value.RedisFailureMode switch
            {
                RedisFailureMode.FailClosed => new RateLimitDecision(false, TimeSpan.FromSeconds(30), true),
                RedisFailureMode.FailOpen => new RateLimitDecision(true, TimeSpan.Zero, true),
                _ => await fallback.HitAsync(policy, partition, permitLimit, window, cancellationToken),
            };
        }
    }
}
