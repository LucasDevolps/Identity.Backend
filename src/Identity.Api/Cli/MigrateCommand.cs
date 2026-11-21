using Identity.Api.Resources;
using Identity.Application.Localization;
using Identity.Infrastructure.Persistence;

namespace Identity.Api.Cli;

public static class MigrateCommand
{
    public static async Task<int> RunAsync(HostApplicationBuilder builder, TextWriter output, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(output);
        builder.Services.AddOperatorLocale();
        builder.Services.AddSingleton<MigrationRunner>();
        using var host = builder.Build();
        var locale = host.Services.GetRequiredService<OperatorLocale>();
        var configuration = host.Services.GetRequiredService<IConfiguration>();
        var connection = configuration.GetConnectionString("Migrations");
        if (string.IsNullOrWhiteSpace(connection))
        {
            await output.WriteLineAsync(locale.Text(ApiMessages.ResourceManager, nameof(ApiMessages.CliMigrationsConnectionRequired)));
            return 2;
        }

        var settings = new MigrationSettings(
            TimeSpan.FromSeconds(configuration.GetValue("Migrations:WaitTimeoutSeconds", 120)),
            TimeSpan.FromSeconds(configuration.GetValue("Migrations:LockTimeoutSeconds", 300)));
        try
        {
            var report = await host.Services.GetRequiredService<MigrationRunner>().RunAsync(connection, settings, cancellationToken);
            await output.WriteLineAsync(report.Applied.Count == 0
                ? locale.Format(ApiMessages.ResourceManager, nameof(ApiMessages.CliMigrationsUpToDate), report.AlreadyApplied.Count)
                : locale.Format(ApiMessages.ResourceManager, nameof(ApiMessages.CliMigrationsApplied), report.Applied.Count, string.Join(", ", report.Applied)));
            return 0;
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            await output.WriteLineAsync(locale.Format(ApiMessages.ResourceManager, nameof(ApiMessages.CliMigrationFailed), exception.GetType().Name, exception.Message));
            return 1;
        }
    }
}
