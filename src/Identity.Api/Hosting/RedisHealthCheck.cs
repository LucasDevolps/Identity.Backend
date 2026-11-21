using Identity.Api.Resources;
using Identity.Application.Localization;
using Identity.Infrastructure.RateLimiting;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace Identity.Api.Hosting;

public sealed class RedisHealthCheck(IServiceProvider services, IOptions<RateLimitingOptions> options, OperatorLocale locale) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        if (!options.Value.Enabled)
        {
            return HealthCheckResult.Degraded(locale.Text(ApiMessages.ResourceManager, nameof(ApiMessages.HealthRateLimitingDisabled)));
        }

        try
        {
            await services.GetRequiredService<IConnectionMultiplexer>().GetDatabase().PingAsync().WaitAsync(cancellationToken);
            return HealthCheckResult.Healthy();
        }
        catch (Exception exception) when (exception is RedisException or TimeoutException or ObjectDisposedException)
        {
            return HealthCheckResult.Degraded(locale.Text(ApiMessages.ResourceManager, nameof(ApiMessages.HealthRedisUnavailable)));
        }
    }
}
