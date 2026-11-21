using Identity.Api.Resources;
using Identity.Application;
using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Features.Administration;
using Identity.Application.Localization;
using Identity.Application.Services;
using Identity.Infrastructure;
using Microsoft.Extensions.Options;

namespace Identity.Api.Cli;

public static class BootstrapAdminCommand
{
    public static async Task<int> RunAsync(HostApplicationBuilder builder, string[] args, TextWriter output, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(output);
        var locale = OperatorLocale.FromName(builder.Configuration[OperatorLocale.ConfigurationKey]);
        var email = Option(args, "--email");
        var displayName = Option(args, "--display-name") ?? locale.Text(ApiMessages.ResourceManager, nameof(ApiMessages.CliBootstrapDefaultDisplayName));
        var cultureName = Option(args, "--culture");
        var printLink = args.Contains("--print-link", StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(email))
        {
            await output.WriteLineAsync(locale.Text(ApiMessages.ResourceManager, nameof(ApiMessages.CliBootstrapUsage)));
            return 2;
        }

        if (cultureName is not null && !SupportedCultures.TryResolve(cultureName, out _))
        {
            await output.WriteLineAsync(locale.Format(ApiMessages.ResourceManager, nameof(ApiMessages.CliUnsupportedCulture), cultureName));
            return 2;
        }

        var emailCulture = cultureName is null ? locale.Culture : SupportedCultures.ResolveOrDefault(cultureName);
        builder.Services.AddSingleton(locale);
        builder.Services.AddMetrics();
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddSingleton<IRequestContext>(new CliRequestContext(emailCulture.Name));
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
                ? locale.Text(ApiMessages.ResourceManager, nameof(ApiMessages.CliAdministratorExists))
                : locale.Format(ApiMessages.ResourceManager, nameof(ApiMessages.CliBootstrapFailed), result.Error, string.Join(", ", result.Details)));
            return 3;
        }

        var created = result.Value!;
        await output.WriteLineAsync(locale.Format(ApiMessages.ResourceManager, nameof(ApiMessages.CliAdministratorCreated), created.UserId, created.ExpiresAt));
        if (printLink)
        {
            await output.WriteLineAsync(created.ActivationLink);
            return 0;
        }

        try
        {
            var message = scope.ServiceProvider.GetRequiredService<EmailComposer>().Compose(created.ActivationEmail);
            await scope.ServiceProvider.GetRequiredService<IEmailSender>().SendAsync(message, cancellationToken);
            await output.WriteLineAsync(locale.Text(ApiMessages.ResourceManager, nameof(ApiMessages.CliActivationSent)));
            return 0;
        }
        catch (Exception exception) when (exception is OptionsValidationException or InvalidOperationException or System.Net.Mail.SmtpException)
        {
            await output.WriteLineAsync(locale.Format(ApiMessages.ResourceManager, nameof(ApiMessages.CliActivationFailed), exception.GetType().Name));
            return 4;
        }
    }

    private static string? Option(string[] args, string name)
    {
        var index = Array.IndexOf(args, name);
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
    }
}
