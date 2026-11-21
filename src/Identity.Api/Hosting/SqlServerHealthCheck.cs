using Identity.Api.Resources;
using Identity.Application.Localization;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace Identity.Api.Hosting;

public sealed class SqlServerHealthCheck(IdentityDbContext db, OperatorLocale locale) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        try
        {
            if (!await db.Database.CanConnectAsync(cancellationToken))
            {
                return HealthCheckResult.Unhealthy(locale.Text(ApiMessages.ResourceManager, nameof(ApiMessages.HealthSqlUnreachable)));
            }

            var pending = await db.Database.GetPendingMigrationsAsync(cancellationToken);
            return pending.Any()
                ? HealthCheckResult.Unhealthy(locale.Text(ApiMessages.ResourceManager, nameof(ApiMessages.HealthSqlPendingMigrations)))
                : HealthCheckResult.Healthy();
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            return HealthCheckResult.Unhealthy(locale.Format(ApiMessages.ResourceManager, nameof(ApiMessages.HealthSqlFailed), exception.GetType().Name));
        }
    }
}
