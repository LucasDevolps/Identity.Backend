using Identity.Application.Localization;
using Identity.Infrastructure.Resources;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace Identity.Infrastructure.Turnstile;

public sealed class TurnstileOptionsValidator(IConfiguration configuration, IHostEnvironment environment, OperatorLocale locale) : IValidateOptions<TurnstileOptions>
{
    public ValidateOptionsResult Validate(string? name, TurnstileOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var production = environment.IsProduction();
        if (!options.Enabled)
        {
            return production ? ValidateOptionsResult.Fail(Text(nameof(InfrastructureMessages.OptionsTurnstileRequiredInProduction))) : ValidateOptionsResult.Success;
        }

        var failures = new List<string>();
        var secret = options.ResolveSecret();
        if (secret is null)
        {
            failures.Add(Text(nameof(InfrastructureMessages.OptionsTurnstileSecret)));
        }

        if (!Uri.TryCreate(options.SiteverifyUrl, UriKind.Absolute, out var url) || !(url.Scheme == Uri.UriSchemeHttps || (!production && url.Scheme == Uri.UriSchemeHttp)))
        {
            failures.Add(Text(nameof(InfrastructureMessages.OptionsTurnstileUrl)));
        }

        if (options.TimeoutSeconds is < 1 or > 30)
        {
            failures.Add(Text(nameof(InfrastructureMessages.OptionsTurnstileTimeout)));
        }

        if (string.IsNullOrWhiteSpace(configuration.GetConnectionString(DependencyInjection.RedisConnectionName)))
        {
            failures.Add(Text(nameof(InfrastructureMessages.OptionsTurnstileRedisRequired)));
        }

        var testSecret = TurnstileTestKeys.IsTestSecret(secret);
        if (production && testSecret && !options.AllowTestKeys)
        {
            failures.Add(Text(nameof(InfrastructureMessages.OptionsTurnstileTestKeyInProduction)));
        }

        if (production && !testSecret && (string.IsNullOrWhiteSpace(options.ExpectedAction) || options.ExpectedHostnames.Count == 0 || options.ExpectedHostnames.Any(string.IsNullOrWhiteSpace)))
        {
            failures.Add(Text(nameof(InfrastructureMessages.OptionsTurnstileExpectationsInProduction)));
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    private string Text(string name) => locale.Text(InfrastructureMessages.ResourceManager, name);
}
