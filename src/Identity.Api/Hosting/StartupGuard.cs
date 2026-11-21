using Identity.Api.Resources;
using Identity.Application.Localization;
using Identity.Infrastructure.Persistence;
using Identity.Infrastructure.Resources;
using Identity.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Identity.Api.Hosting;

public sealed class StartupGuard(IServiceProvider services, IHostEnvironment environment, IOptions<DatabaseSettings> database, OperatorLocale locale, ILogger<StartupGuard> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        if (environment.IsProduction() && !DependencyInjection.HasRedis(services))
        {
            throw new InvalidOperationException(locale.Text(InfrastructureMessages.ResourceManager, nameof(InfrastructureMessages.OptionsRateLimitingRedisRequired)));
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
