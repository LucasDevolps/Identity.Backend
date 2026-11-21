using System.Net;
using Identity.Application.Localization;
using Identity.Api.Cli;
using Identity.Application.Abstractions;
using Identity.Infrastructure.Persistence;
using Identity.IntegrationTests.Infrastructure;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Testcontainers.MsSql;

namespace Identity.IntegrationTests;

public sealed class MigrationTests(SqlServerFixture sql)
{
    private static readonly MigrationSettings Settings = new(TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(60));

    [Fact]
    public async Task Empty_database_receives_every_migration_and_second_run_is_a_no_op()
    {
        var connection = await sql.CreateDatabaseAsync("empty", migrate: false);
        var runner = new MigrationRunner(OperatorLocale.FromName(null), NullLogger<MigrationRunner>.Instance);

        var first = await runner.RunAsync(connection, Settings, CancellationToken.None);
        var second = await runner.RunAsync(connection, Settings, CancellationToken.None);

        Assert.Equal(MigrationRunner.KnownMigrations(), first.Applied);
        Assert.Equal(2, first.Applied.Count);
        Assert.Empty(second.Applied);
        Assert.Equal(2, second.AlreadyApplied.Count);
        Assert.Equal(7, await ScalarAsync<int>(connection, "SELECT COUNT(*) FROM sys.tables t JOIN sys.schemas s ON s.schema_id = t.schema_id WHERE s.name = 'auth' AND t.name <> '__EFMigrationsHistory' AND t.name <> 'DataProtectionKeys'"));
    }

    [Fact]
    public async Task Concurrent_runners_are_serialized_and_apply_each_migration_once()
    {
        var connection = await sql.CreateDatabaseAsync("concurrent", migrate: false);

        var reports = await Task.WhenAll(Enumerable.Range(0, 3).Select(_ =>
            new MigrationRunner(OperatorLocale.FromName(null), NullLogger<MigrationRunner>.Instance).RunAsync(connection, Settings, CancellationToken.None)));

        Assert.Equal(2, reports.Sum(r => r.Applied.Count));
        Assert.Equal(2, await ScalarAsync<int>(connection, "SELECT COUNT(*) FROM auth.__EFMigrationsHistory"));
    }

    [Fact]
    public async Task Upgrade_from_the_previous_schema_preserves_existing_data()
    {
        var connection = await sql.CreateDatabaseAsync("upgrade", migrate: false, readCommittedSnapshot: false);
        var runner = new MigrationRunner(OperatorLocale.FromName(null), NullLogger<MigrationRunner>.Instance);
        var initial = await runner.RunAsync(connection, Settings with { TargetMigration = "InitialSchema" }, CancellationToken.None);
        Assert.Single(initial.Applied);
        Assert.Equal(0, await ScalarAsync<int>(connection, "SELECT COUNT(*) FROM sys.columns WHERE object_id = OBJECT_ID('auth.Sessions') AND name = 'UserAgent'"));

        await using (var factoryOnOldSchema = new IdentityApiFactory(connection).With("Database:VerifySchemaOnStartup", "false"))
        {
            var hash = factoryOnOldSchema.Services.GetRequiredService<IPasswordHashing>().Hash(TestUserBuilder.DefaultPassword);
            await ExecuteAsync(connection, $"""
                INSERT INTO auth.Users (Id, Email, NormalizedEmail, DisplayName, PasswordHash, Status, IsAdministrator, SecurityStamp, FailedLoginCount, LastTotpTimeStep, CreatedAt)
                VALUES ('{Guid.NewGuid()}', 'legacy@example.com', 'LEGACY@EXAMPLE.COM', 'Legacy', '{hash}', 1, 0, 1, 0, 0, SYSDATETIMEOFFSET());
                """);
        }

        var upgrade = await runner.RunAsync(connection, Settings, CancellationToken.None);

        Assert.Equal(["20261121011945_AddSessionUserAgentAndAuditIndex"], upgrade.Applied);
        Assert.Equal(1, await ScalarAsync<int>(connection, "SELECT COUNT(*) FROM auth.Users WHERE NormalizedEmail = 'LEGACY@EXAMPLE.COM'"));
        await using var factory = new IdentityApiFactory(connection);
        Assert.Equal(HttpStatusCode.OK, (await factory.CreateAuthClient().LoginAsync("legacy@example.com", TestUserBuilder.DefaultPassword)).StatusCode);
        Assert.Contains(factory.Logs.Entries, e => e.Contains("READ_COMMITTED_SNAPSHOT está desligado", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Unknown_target_migration_fails()
    {
        var connection = await sql.CreateDatabaseAsync("target", migrate: false);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new MigrationRunner(OperatorLocale.FromName(null), NullLogger<MigrationRunner>.Instance).RunAsync(connection, Settings with { TargetMigration = "DoesNotExist" }, CancellationToken.None));
    }

    [Fact]
    public async Task Migrate_command_applies_then_reports_up_to_date()
    {
        var connection = await sql.CreateDatabaseAsync("command", migrate: false);
        var first = new StringWriter();
        var second = new StringWriter();

        Assert.Equal(0, await CommandLine.RunAsync([CommandLine.Migrate, $"--ConnectionStrings:Migrations={connection}"], first, CancellationToken.None));
        Assert.Equal(0, await CommandLine.RunAsync([CommandLine.Migrate, $"--ConnectionStrings:Migrations={connection}"], second, CancellationToken.None));

        Assert.Contains("2 migration(s) aplicada(s)", first.ToString(), StringComparison.Ordinal);
        Assert.Contains("já está atualizado", second.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Migrate_command_fails_closed_without_connection_or_database()
    {
        var output = new StringWriter();
        var unreachable = "Server=127.0.0.1,1;Database=x;User ID=x;Password=x;TrustServerCertificate=True;Connect Timeout=1";

        Assert.Equal(2, await CommandLine.RunAsync([CommandLine.Migrate], new StringWriter(), CancellationToken.None));
        Assert.Equal(1, await CommandLine.RunAsync(
            [CommandLine.Migrate, $"--ConnectionStrings:Migrations={unreachable}", "--Migrations:WaitTimeoutSeconds=1"], output, CancellationToken.None));
        Assert.Contains("A migração falhou", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("Password=x", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Api_refuses_to_start_on_an_outdated_schema_and_readiness_reports_it()
    {
        var connection = await sql.CreateDatabaseAsync("outdated", migrate: false);

        await using (var guarded = new IdentityApiFactory(connection))
        {
            var exception = Assert.ThrowsAny<Exception>(() => guarded.Start());
            Assert.Contains("migration", exception.ToString(), StringComparison.OrdinalIgnoreCase);
        }

        await using var unguarded = new IdentityApiFactory(connection).With("Database:VerifySchemaOnStartup", "false");
        var client = unguarded.CreateAuthClient();
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.GetAsync("/health/ready")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health/live")).StatusCode);
    }

    [Fact]
    public async Task Provisioning_script_creates_least_privilege_logins_for_migrations_and_runtime()
    {
        var database = $"prov_{Guid.NewGuid():N}";
        const string migratorPassword = "Migrator-Pass-12345";
        const string appPassword = "Runtime-Pass-67890";
        var suffix = Guid.NewGuid().ToString("N")[..8];
        var migratorLogin = $"identity_migrator_{suffix}";
        var appLogin = $"identity_app_{suffix}";
        await sql.Container.CopyAsync(await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "Sql", "provision-database.sql")), "/tmp/provision.sql");
        var command = $"DatabaseName={database} MigratorLogin={migratorLogin} MigratorPassword={migratorPassword} AppLogin={appLogin} AppPassword={appPassword} " +
                      $"SQLCMDPASSWORD='{MsSqlBuilder.DefaultPassword}' $(ls /opt/mssql-tools*/bin/sqlcmd | head -1) -S localhost -U sa -C -b -i /tmp/provision.sql";

        var first = await sql.Container.ExecAsync(["/bin/bash", "-c", command]);
        var second = await sql.Container.ExecAsync(["/bin/bash", "-c", command]);

        Assert.True(first.ExitCode == 0, first.Stderr + first.Stdout);
        Assert.Equal(0, second.ExitCode);
        var migrator = LoginConnection(database, migratorLogin, migratorPassword);
        var runtime = LoginConnection(database, appLogin, appPassword);
        var report = await new MigrationRunner(OperatorLocale.FromName(null), NullLogger<MigrationRunner>.Instance).RunAsync(migrator, Settings, CancellationToken.None);
        Assert.Equal(2, report.Applied.Count);

        await using var factory = new IdentityApiFactory(runtime);
        var user = await factory.User().CreateAsync();
        Assert.Equal(HttpStatusCode.OK, (await factory.CreateAuthClient().LoginAsync(user.Email, user.Password)).StatusCode);

        await AssertDeniedAsync(runtime, "CREATE TABLE auth.Intruder (Id int)");
        await AssertDeniedAsync(runtime, "UPDATE auth.AuditEvents SET Outcome = 'tampered'");
        await AssertDeniedAsync(runtime, "DELETE FROM auth.AuditEvents");
        await AssertDeniedAsync(runtime, "DELETE FROM auth.__EFMigrationsHistory");
        await AssertDeniedAsync(migrator, "CREATE DATABASE intruder_db");
        Assert.Equal(0, await ScalarAsync<int>(migrator, "SELECT IS_MEMBER('db_owner')"));
        Assert.Equal(0, await ScalarAsync<int>(runtime, "SELECT IS_MEMBER('db_owner')"));
        Assert.Equal(1, await ScalarAsync<int>(runtime, "SELECT CAST(is_read_committed_snapshot_on AS int) FROM sys.databases WHERE database_id = DB_ID()"));
        Assert.DoesNotContain(factory.Logs.Entries, e => e.Contains("READ_COMMITTED_SNAPSHOT está desligado", StringComparison.Ordinal));
    }

    private string LoginConnection(string database, string login, string password) =>
        new SqlConnectionStringBuilder(sql.Container.GetConnectionString())
        {
            InitialCatalog = database,
            UserID = login,
            Password = password,
            TrustServerCertificate = true,
        }.ConnectionString;

    private static async Task AssertDeniedAsync(string connection, string statement)
    {
        var exception = await Assert.ThrowsAsync<SqlException>(() => ExecuteAsync(connection, statement));
        Assert.Contains(exception.Number, new[] { 229, 262, 230, 1088, 2760, 3701 });
    }

    private static async Task ExecuteAsync(string connection, string sql)
    {
        await using var db = new SqlConnection(connection);
        await db.OpenAsync();
        await using var command = new SqlCommand(sql, db);
        await command.ExecuteNonQueryAsync();
    }

    private static async Task<T> ScalarAsync<T>(string connection, string sql)
    {
        await using var db = new SqlConnection(connection);
        await db.OpenAsync();
        await using var command = new SqlCommand(sql, db);
        return (T)Convert.ChangeType((await command.ExecuteScalarAsync())!, typeof(T), System.Globalization.CultureInfo.InvariantCulture);
    }
}
