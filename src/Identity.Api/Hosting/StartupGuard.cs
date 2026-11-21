using Identity.Api.Resources;
using Identity.Application.Localization;
using Identity.Infrastructure.Persistence;
using Identity.Infrastructure.RateLimiting;
using Identity.Infrastructure.Resources;
using Identity.Infrastructure.Turnstile;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace Identity.Api.Hosting;

public sealed class StartupGuard(IServiceProvider services, IOptions<DatabaseSettings> database, IOptions<RateLimitingOptions> rateLimiting, IOptions<TurnstileOptions> turnstile, OperatorLocale locale, ILogger<StartupGuard> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        if (rateLimiting.Value.Enabled || turnstile.Value.Enabled)
        {
            services.GetRequiredService<IConnectionMultiplexer>();
        }

        if (turnstile.Value.Enabled && TurnstileTestKeys.IsTestSecret(turnstile.Value.ResolveSecret()))
        {
            logger.LogOperator(locale, LogLevel.Warning, InfrastructureMessages.ResourceManager, nameof(InfrastructureMessages.LogTurnstileTestKeys));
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
            throw new InvalidOperationException(locale.Format(ApiMessages.ResourceManager, nameof(ApiMessages.StartupSchemaMissing), pending.Count));
        }

        logger.LogOperator(locale, LogLevel.Information, ApiMessages.ResourceManager, nameof(ApiMessages.LogStartupSchemaUpToDate), MigrationRunner.KnownMigrations().Count);
        var snapshot = await db.Database
            .SqlQuery<bool>($"SELECT is_read_committed_snapshot_on AS [Value] FROM sys.databases WHERE database_id = DB_ID()")
            .SingleAsync(cancellationToken);
        if (!snapshot)
        {
            logger.LogOperator(locale, LogLevel.Warning, ApiMessages.ResourceManager, nameof(ApiMessages.LogStartupSnapshotOff));
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
