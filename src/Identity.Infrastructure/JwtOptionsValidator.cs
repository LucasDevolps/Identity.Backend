using Identity.Application.Localization;
using Identity.Infrastructure.Resources;
using Identity.Infrastructure.Security;
using Microsoft.Extensions.Options;

namespace Identity.Infrastructure;

public sealed class JwtOptionsValidator(OperatorLocale locale) : IValidateOptions<JwtOptions>
{
    public ValidateOptionsResult Validate(string? name, JwtOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var failures = new List<string>();
        if (!Uri.TryCreate(options.Issuer, UriKind.Absolute, out _))
        {
            failures.Add(Text(nameof(InfrastructureMessages.JwtIssuer)));
        }

        if (options.Audiences.Count == 0 || options.Audiences.Any(string.IsNullOrWhiteSpace))
        {
            failures.Add(Text(nameof(InfrastructureMessages.JwtAudiences)));
        }

        if (options.AccessTokenMinutes is < 1 or > 60)
        {
            failures.Add(Text(nameof(InfrastructureMessages.JwtAccessTokenMinutes)));
        }

        if (options.ClockSkewSeconds is < 0 or > 300)
        {
            failures.Add(Text(nameof(InfrastructureMessages.JwtClockSkew)));
        }

        try
        {
            SigningKeyStore.Load(options, locale.Culture);
        }
        catch (InvalidOperationException exception)
        {
            failures.Add(exception.Message);
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    private string Text(string name) => locale.Text(InfrastructureMessages.ResourceManager, name);
}
