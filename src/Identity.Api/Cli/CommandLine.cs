using Identity.Application;
using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Features.Administration;
using Identity.Infrastructure;
using Identity.Infrastructure.Persistence;
using Microsoft.Extensions.Options;

namespace Identity.Api.Cli;

public static class CommandLine
{
    public const string Migrate = "migrate";
    public const string BootstrapAdmin = "bootstrap-admin";
    public const string HealthCheck = "healthcheck";

    public static bool IsCommand(string argument) => argument is Migrate or BootstrapAdmin or HealthCheck;

    public static async Task<int> RunAsync(string[] args, TextWriter output, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(args);
        var configurationArgs = args[1..].Where(a => a.StartsWith("--", StringComparison.Ordinal) && a.Contains('=', StringComparison.Ordinal)).ToArray();
        var commandArgs = args[1..].Except(configurationArgs, StringComparer.Ordinal).ToArray();
        var builder = Host.CreateApplicationBuilder(configurationArgs);
        return args[0] switch
        {
            Migrate => await MigrateCommand.RunAsync(builder, output, cancellationToken),
            BootstrapAdmin => await BootstrapAdminCommand.RunAsync(builder, commandArgs, output, cancellationToken),
            _ => await HealthProbeCommand.RunAsync(builder.Configuration, output, cancellationToken),
        };
    }
}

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

public static class BootstrapAdminCommand
{
    public static async Task<int> RunAsync(HostApplicationBuilder builder, string[] args, TextWriter output, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(output);
        var email = Option(args, "--email");
        var displayName = Option(args, "--display-name") ?? "Administrator";
        var printLink = args.Contains("--print-link", StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(email))
        {
            await output.WriteLineAsync("Usage: bootstrap-admin --email <address> [--display-name <name>] [--print-link]");
            return 2;
        }

        builder.Services.AddMetrics();
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddSingleton<IRequestContext, CliRequestContext>();
        builder.Services.AddIdentityApplication();
        builder.Services.AddIdentityPersistence();
        builder.Services.AddIdentityEmail(backgroundDispatch: false);
        builder.Services.AddOptions<PasswordResetOptions>().BindConfiguration(PasswordResetOptions.SectionName);
        using var host = builder.Build();
        using var scope = host.Services.CreateScope();
        var handler = scope.ServiceProvider.GetRequiredService<BootstrapAdministratorHandler>();
        var result = await handler.HandleAsync(new BootstrapAdministratorCommand(email, displayName), cancellationToken);
        if (!result.Succeeded)
        {
            await output.WriteLineAsync(result.Error == ErrorCodes.AdministratorExists
                ? "An administrator already exists. Use the administration API or the password recovery flow instead."
                : $"Bootstrap failed: {result.Error} {string.Join(", ", result.Details)}");
            return 3;
        }

        var created = result.Value!;
        await output.WriteLineAsync($"Administrator {created.UserId} created without a password. The activation link expires at {created.ExpiresAt:O}.");
        if (printLink)
        {
            await output.WriteLineAsync(created.ActivationLink);
            return 0;
        }

        try
        {
            await scope.ServiceProvider.GetRequiredService<IEmailSender>().SendAsync(created.ActivationMessage, cancellationToken);
            await output.WriteLineAsync("The activation link was sent to the administrator e-mail address.");
            return 0;
        }
        catch (Exception exception) when (exception is OptionsValidationException or InvalidOperationException or System.Net.Mail.SmtpException)
        {
            await output.WriteLineAsync($"The activation e-mail could not be sent ({exception.GetType().Name}). Fix the SMTP settings and use POST /api/auth/password/forgot for this address.");
            return 4;
        }
    }

    private static string? Option(string[] args, string name)
    {
        var index = Array.IndexOf(args, name);
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
    }

    private sealed class CliRequestContext : IRequestContext
    {
        public string? IpAddress => null;

        public string? TraceId => null;

        public string? UserAgent => "identity-cli";
    }
}

public static class HealthProbeCommand
{
    public static async Task<int> RunAsync(IConfiguration configuration, TextWriter output, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(output);
        var url = configuration["HealthProbe:Url"] ?? "http://127.0.0.1:8081/health/ready";
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
        try
        {
            using var response = await client.GetAsync(new Uri(url), cancellationToken);
            await output.WriteLineAsync($"{(int)response.StatusCode}");
            return response.IsSuccessStatusCode ? 0 : 1;
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException)
        {
            await output.WriteLineAsync($"unreachable: {exception.GetType().Name}");
            return 1;
        }
    }
}
