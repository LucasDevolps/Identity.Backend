using Identity.Infrastructure.Persistence;

namespace Identity.Api.Cli;

public static class MigrateCommand
{
    public static async Task<int> RunAsync(HostApplicationBuilder builder, TextWriter output, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(output);
        builder.Services.AddSingleton<MigrationRunner>();
        using var host = builder.Build();
        var configuration = host.Services.GetRequiredService<IConfiguration>();
        var connection = configuration.GetConnectionString("Migrations");
        if (string.IsNullOrWhiteSpace(connection))
        {
            await output.WriteLineAsync("ConnectionStrings:Migrations is required for the migrate command.");
            return 2;
        }

        var settings = new MigrationSettings(
            TimeSpan.FromSeconds(configuration.GetValue("Migrations:WaitTimeoutSeconds", 120)),
            TimeSpan.FromSeconds(configuration.GetValue("Migrations:LockTimeoutSeconds", 300)));
        try
        {
            var report = await host.Services.GetRequiredService<MigrationRunner>().RunAsync(connection, settings, cancellationToken);
            await output.WriteLineAsync(report.Applied.Count == 0
                ? $"Database already up to date ({report.AlreadyApplied.Count} migrations applied)."
                : $"Applied {report.Applied.Count} migration(s): {string.Join(", ", report.Applied)}.");
            return 0;
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            await output.WriteLineAsync($"Migration failed: {exception.GetType().Name}: {exception.Message}");
            return 1;
        }
    }
}
