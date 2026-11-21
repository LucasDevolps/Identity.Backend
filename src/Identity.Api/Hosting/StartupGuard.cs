using Identity.Infrastructure;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Identity.Api.Hosting;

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
