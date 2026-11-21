using System.Collections.Concurrent;
using Identity.Infrastructure.Persistence;
using Identity.IntegrationTests.Infrastructure;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging.Abstractions;
using Testcontainers.MsSql;
using Testcontainers.Redis;

[assembly: AssemblyFixture(typeof(SqlServerFixture))]
[assembly: AssemblyFixture(typeof(RedisFixture))]

namespace Identity.IntegrationTests.Infrastructure;

public sealed class SqlServerFixture : IAsyncLifetime
{
    public const string Image = "mcr.microsoft.com/mssql/server:2022-latest";

    private readonly ConcurrentDictionary<string, Lazy<Task<IdentityApiFactory>>> _shared = new();

    public MsSqlContainer Container { get; } = new MsSqlBuilder(Image)
        .WithEnvironment("MSSQL_MEMORY_LIMIT_MB", "2048")
        .Build();

    public async ValueTask InitializeAsync() => await Container.StartAsync();

    public string ConnectionString(string database) =>
        new SqlConnectionStringBuilder(Container.GetConnectionString()) { InitialCatalog = database, TrustServerCertificate = true, Encrypt = true }.ConnectionString;

    public async Task<string> CreateDatabaseAsync(string prefix, bool migrate = true, bool readCommittedSnapshot = true)
    {
        var name = $"{prefix}_{Guid.NewGuid():N}";
        await ExecuteMasterAsync(readCommittedSnapshot
            ? $"CREATE DATABASE [{name}]; ALTER DATABASE [{name}] SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;"
            : $"CREATE DATABASE [{name}];");
        var connection = ConnectionString(name);
        if (migrate)
        {
            await new MigrationRunner(NullLogger<MigrationRunner>.Instance)
                .RunAsync(connection, new MigrationSettings(TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(60)), CancellationToken.None);
        }

        return connection;
    }

    public async Task ExecuteMasterAsync(string sql)
    {
        await using var connection = new SqlConnection(Container.GetConnectionString());
        await connection.OpenAsync();
        await using var command = new SqlCommand(sql, connection);
        await command.ExecuteNonQueryAsync();
    }

    public Task<IdentityApiFactory> SharedFactoryAsync(string key, Action<IdentityApiFactory>? configure = null) =>
        _shared.GetOrAdd(key, _ => new Lazy<Task<IdentityApiFactory>>(async () =>
        {
            var factory = new IdentityApiFactory(await CreateDatabaseAsync(key));
            configure?.Invoke(factory);
            factory.Start();
            return factory;
        })).Value;

    public async ValueTask DisposeAsync()
    {
        foreach (var lazy in _shared.Values.Where(l => l.IsValueCreated))
        {
            await (await lazy.Value).DisposeAsync();
        }

        await Container.DisposeAsync();
    }
}

public sealed class RedisFixture : IAsyncLifetime
{
    public const string Image = "redis:8.2-alpine";

    public RedisContainer Container { get; } = new RedisBuilder(Image).Build();

    public string ConnectionString => Container.GetConnectionString();

    public async ValueTask InitializeAsync() => await Container.StartAsync();

    public async ValueTask DisposeAsync() => await Container.DisposeAsync();
}
