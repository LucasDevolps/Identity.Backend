using Identity.Infrastructure.Security;
using Microsoft.Extensions.Options;

namespace Identity.Infrastructure;

public sealed class JwtOptionsValidator : IValidateOptions<JwtOptions>
{
    public ValidateOptionsResult Validate(string? name, JwtOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var failures = new List<string>();
        if (!Uri.TryCreate(options.Issuer, UriKind.Absolute, out _))
        {
            failures.Add("Jwt:Issuer must be an absolute URI.");
        }

        if (options.Audiences.Count == 0 || options.Audiences.Any(string.IsNullOrWhiteSpace))
        {
            failures.Add("Jwt:Audiences needs at least one non-empty audience.");
        }

        if (options.AccessTokenMinutes is < 1 or > 60)
        {
            failures.Add("Jwt:AccessTokenMinutes must be between 1 and 60.");
        }

        if (options.ClockSkewSeconds is < 0 or > 300)
        {
            failures.Add("Jwt:ClockSkewSeconds must be between 0 and 300.");
        }

        try
        {
            SigningKeyStore.Load(options);
        }
        catch (InvalidOperationException exception)
        {
            failures.Add(exception.Message);
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}
