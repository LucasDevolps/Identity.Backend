using Testcontainers.Redis;

namespace Identity.IntegrationTests.Infrastructure;

public sealed class RedisFixture : IAsyncLifetime
{
    public const string Image = "redis:8.2-alpine";

    public RedisContainer Container { get; } = new RedisBuilder(Image).Build();

    public static string Shared { get; private set; } = string.Empty;

    public string ConnectionString => Container.GetConnectionString();

    public async ValueTask InitializeAsync()
    {
        await Container.StartAsync();
        Shared = ConnectionString;
    }

    public async ValueTask DisposeAsync() => await Container.DisposeAsync();
}
