using Identity.Infrastructure.Telemetry;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace Identity.Infrastructure.RateLimiting;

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
