using Identity.Infrastructure;
using Identity.Infrastructure.RateLimiting;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace Identity.Api.Hosting;

public sealed class RedisHealthCheck(IServiceProvider services, IOptions<RateLimitingOptions> options) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        if (!DependencyInjection.HasRedis(services))
        {
            return HealthCheckResult.Degraded("Redis is not configured; rate limits are local to this instance.");
        }

        try
        {
            await services.GetRequiredService<IConnectionMultiplexer>().GetDatabase().PingAsync();
            return HealthCheckResult.Healthy();
        }
        catch (Exception exception) when (exception is RedisException or TimeoutException)
        {
            return options.Value.RedisFailureMode == RedisFailureMode.FailClosed
                ? HealthCheckResult.Unhealthy("Redis is unavailable and the failure mode is FailClosed.")
                : HealthCheckResult.Degraded($"Redis is unavailable; applying {options.Value.RedisFailureMode}.");
        }
    }
}
