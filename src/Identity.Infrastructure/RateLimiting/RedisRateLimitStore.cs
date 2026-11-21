using Identity.Application.Localization;
using Identity.Infrastructure.Resources;
using Identity.Infrastructure.Security;
using Identity.Infrastructure.Telemetry;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace Identity.Infrastructure.RateLimiting;

public sealed class RedisRateLimitStore(
    IConnectionMultiplexer redis,
    IOptions<RateLimitingOptions> options,
    IOptions<DeploymentOptions> deployment,
    IdentityTelemetry telemetry,
    OperatorLocale locale,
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

    public static string Key(string deploymentId, string policy, string partition) => $"identity:{deploymentId}:rl:{policy}:{partition}";

    public async Task<RateLimitDecision> HitAsync(string policy, string partition, int permitLimit, TimeSpan window, CancellationToken cancellationToken)
    {
        var key = new RedisKey(Key(deployment.Value.Id, policy, partition));
        try
        {
            var result = (RedisResult[])(await redis.GetDatabase().ScriptEvaluateAsync(Script, [key], [(long)window.TotalMilliseconds]).WaitAsync(cancellationToken))!;
            var count = (long)result[0];
            var ttl = TimeSpan.FromMilliseconds((long)result[1]);
            return new RateLimitDecision(count <= permitLimit, ttl, false);
        }
        catch (Exception exception) when (exception is RedisException or TimeoutException or ObjectDisposedException)
        {
            telemetry.RateLimitStoreFailure(policy);
            logger.LogOperator(
                locale,
                LogLevel.Warning,
                InfrastructureMessages.ResourceManager,
                nameof(InfrastructureMessages.LogRateLimitStoreUnavailable),
                exception.GetType().Name,
                policy,
                options.Value.FailureModeFor(policy));
            return new RateLimitDecision(false, RateLimitingOptions.UnavailableRetryAfter, true);
        }
    }
}
