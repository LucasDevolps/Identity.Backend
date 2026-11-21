using Identity.Application;
using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Features.Administration;
using Identity.Infrastructure;
using Microsoft.Extensions.Options;

namespace Identity.Api.Cli;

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
}
