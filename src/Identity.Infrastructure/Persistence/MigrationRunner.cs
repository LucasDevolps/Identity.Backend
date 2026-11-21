using System.Data;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Logging;

namespace Identity.Infrastructure.Persistence;

public sealed record MigrationSettings(TimeSpan WaitTimeout, TimeSpan LockTimeout, string? TargetMigration = null);

public sealed record MigrationReport(IReadOnlyList<string> Applied, IReadOnlyList<string> AlreadyApplied);

public sealed class MigrationRunner(ILogger<MigrationRunner> logger)
{
    public const string LockResource = "identity:migrations";
    public const string RuntimeRole = "identity_runtime_role";

    private const string RuntimePermissionsSql = """
        IF DATABASE_PRINCIPAL_ID(N'identity_runtime_role') IS NOT NULL
        BEGIN
            IF OBJECT_ID(N'[auth].[AuditEvents]') IS NOT NULL
                DENY UPDATE, DELETE ON OBJECT::[auth].[AuditEvents] TO [identity_runtime_role];
            IF OBJECT_ID(N'[auth].[__EFMigrationsHistory]') IS NOT NULL
                DENY INSERT, UPDATE, DELETE ON OBJECT::[auth].[__EFMigrationsHistory] TO [identity_runtime_role];
        END
        """;

    public static IReadOnlyList<string> KnownMigrations()
    {
        using var db = new IdentityDbContext(SqlServerSetup.Configure(new DbContextOptionsBuilder<IdentityDbContext>(), "Server=unused").Options);
        return db.Database.GetMigrations().ToList();
    }

    public async Task<MigrationReport> RunAsync(string connectionString, MigrationSettings settings, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);
        ArgumentNullException.ThrowIfNull(settings);
        await using var connection = await OpenWithRetryAsync(connectionString, settings.WaitTimeout, cancellationToken);
        await AcquireLockAsync(connection, settings.LockTimeout, cancellationToken);
        try
        {
            await using var db = new IdentityDbContext(SqlServerSetup.Configure(new DbContextOptionsBuilder<IdentityDbContext>(), connection).Options);
            var already = (await db.Database.GetAppliedMigrationsAsync(cancellationToken)).ToList();
            var pending = (await db.Database.GetPendingMigrationsAsync(cancellationToken)).ToList();
            if (settings.TargetMigration is not null)
            {
                var all = db.Database.GetMigrations().ToList();
                var targetIndex = all.FindIndex(m => m.EndsWith(settings.TargetMigration, StringComparison.Ordinal));
                if (targetIndex < 0)
                {
                    throw new InvalidOperationException("The requested target migration does not exist.");
                }

                pending = pending.Where(m => all.IndexOf(m) <= targetIndex).ToList();
                await db.GetService<IMigrator>().MigrateAsync(all[targetIndex], cancellationToken);
            }
            else
            {
                await db.Database.MigrateAsync(cancellationToken);
                var remaining = await db.Database.GetPendingMigrationsAsync(cancellationToken);
                if (remaining.Any())
                {
                    throw new InvalidOperationException("Migrations are still pending after the migration run.");
                }
            }

            await db.Database.ExecuteSqlRawAsync(RuntimePermissionsSql, cancellationToken);
            logger.LogInformation("Database migration finished. Applied {AppliedCount} migration(s); {AlreadyCount} were already applied.", pending.Count, already.Count);
            foreach (var migration in pending)
            {
                logger.LogInformation("Applied migration {Migration}.", migration);
            }

            return new MigrationReport(pending, already);
        }
        finally
        {
            await ReleaseLockAsync(connection);
        }
    }

    private async Task<SqlConnection> OpenWithRetryAsync(string connectionString, TimeSpan waitTimeout, CancellationToken cancellationToken)
    {
        var deadline = DateTimeOffset.UtcNow + waitTimeout;
        var attempt = 0;
        while (true)
        {
            attempt++;
            var connection = new SqlConnection(connectionString);
            try
            {
                await connection.OpenAsync(cancellationToken);
                return connection;
            }
            catch (SqlException exception) when (DateTimeOffset.UtcNow < deadline)
            {
                await connection.DisposeAsync();
                logger.LogWarning("SQL Server is not ready yet (attempt {Attempt}, error {ErrorNumber}). Retrying.", attempt, exception.Number);
                await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken);
            }
            catch
            {
                await connection.DisposeAsync();
                throw;
            }
        }
    }

    private static async Task AcquireLockAsync(SqlConnection connection, TimeSpan timeout, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = "sp_getapplock";
        command.CommandType = CommandType.StoredProcedure;
        command.CommandTimeout = (int)Math.Ceiling(timeout.TotalSeconds) + 30;
        command.Parameters.AddWithValue("@Resource", LockResource);
        command.Parameters.AddWithValue("@LockMode", "Exclusive");
        command.Parameters.AddWithValue("@LockOwner", "Session");
        command.Parameters.AddWithValue("@LockTimeout", (int)timeout.TotalMilliseconds);
        var result = command.Parameters.Add("@ReturnValue", SqlDbType.Int);
        result.Direction = ParameterDirection.ReturnValue;
        await command.ExecuteNonQueryAsync(cancellationToken);
        if ((int)result.Value < 0)
        {
            throw new TimeoutException("Another migration run holds the migration lock.");
        }
    }

    private static async Task ReleaseLockAsync(SqlConnection connection)
    {
        if (connection.State != ConnectionState.Open)
        {
            return;
        }

        await using var command = connection.CreateCommand();
        command.CommandText = "sp_releaseapplock";
        command.CommandType = CommandType.StoredProcedure;
        command.Parameters.AddWithValue("@Resource", LockResource);
        command.Parameters.AddWithValue("@LockOwner", "Session");
        await command.ExecuteNonQueryAsync(CancellationToken.None);
    }
}
