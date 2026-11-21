using Identity.Infrastructure;
using Identity.Infrastructure.Persistence;
using Identity.Infrastructure.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace Identity.Api.Hosting;

public sealed class DatabaseSettings
{
    public const string SectionName = "Database";

    public bool VerifySchemaOnStartup { get; set; } = true;
}

public sealed class SqlServerHealthCheck(IdentityDbContext db) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        try
        {
            if (!await db.Database.CanConnectAsync(cancellationToken))
            {
                return HealthCheckResult.Unhealthy("SQL Server is not reachable.");
            }

            var pending = await db.Database.GetPendingMigrationsAsync(cancellationToken);
            return pending.Any()
                ? HealthCheckResult.Unhealthy("The database schema has pending migrations.")
                : HealthCheckResult.Healthy();
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            return HealthCheckResult.Unhealthy($"SQL Server check failed ({exception.GetType().Name}).");
        }
    }
}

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

public sealed class StartupGuard(IServiceProvider services, IHostEnvironment environment, IOptions<DatabaseSettings> database, ILogger<StartupGuard> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        if (environment.IsProduction() && !DependencyInjection.HasRedis(services))
        {
            throw new InvalidOperationException("ConnectionStrings:Redis is required in Production for shared rate limiting.");
        }

        if (!database.Value.VerifySchemaOnStartup)
        {
            return;
        }

        using var scope = services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();
        var pending = (await db.Database.GetPendingMigrationsAsync(cancellationToken)).ToList();
        if (pending.Count > 0)
        {
            throw new InvalidOperationException($"The database schema is missing {pending.Count} migration(s). Run the migrator before starting the API.");
        }

        logger.LogInformation("Database schema is up to date ({Count} migrations known).", MigrationRunner.KnownMigrations().Count);
        var snapshot = await db.Database
            .SqlQuery<bool>($"SELECT is_read_committed_snapshot_on AS [Value] FROM sys.databases WHERE database_id = DB_ID()")
            .SingleAsync(cancellationToken);
        if (!snapshot)
        {
            logger.LogWarning("READ_COMMITTED_SNAPSHOT is off for the identity database; concurrent session checks can deadlock. Run deploy/sql/provision-database.sql or enable it.");
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
