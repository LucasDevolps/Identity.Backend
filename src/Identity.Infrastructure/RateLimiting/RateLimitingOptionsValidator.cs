using Identity.Application.Localization;
using Identity.Infrastructure.Resources;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace Identity.Infrastructure.RateLimiting;

public sealed class RateLimitingOptionsValidator(IConfiguration configuration, IHostEnvironment environment, OperatorLocale locale) : IValidateOptions<RateLimitingOptions>
{
    public ValidateOptionsResult Validate(string? name, RateLimitingOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var failures = new List<string>();
        if (options.Policies.Values.Any(p => p.PermitLimit is < 1 or > 100_000 || p.WindowSeconds is < 1 or > 86_400))
        {
            failures.Add(Text(nameof(InfrastructureMessages.OptionsRateLimitingPolicies)));
        }

        if (options.RedisFailureMode == RedisFailureMode.LocalFallback || options.Policies.Values.Any(p => p.RedisFailureMode == RedisFailureMode.LocalFallback))
        {
            failures.Add(Text(nameof(InfrastructureMessages.OptionsRateLimitingLocalFallback)));
        }

        if (options.Policies.TryGetValue(RateLimitPolicies.Login, out var login) && login.RedisFailureMode == RedisFailureMode.FailOpen)
        {
            failures.Add(Text(nameof(InfrastructureMessages.OptionsRateLimitingLoginFailOpen)));
        }

        if (options.Enabled && string.IsNullOrWhiteSpace(configuration.GetConnectionString(DependencyInjection.RedisConnectionName)))
        {
            failures.Add(Text(nameof(InfrastructureMessages.OptionsRateLimitingRedisRequired)));
        }

        var key = options.PartitionKey;
        var keyMissingInProduction = options.Enabled && environment.IsProduction() && string.IsNullOrWhiteSpace(key);
        if (keyMissingInProduction || (!string.IsNullOrWhiteSpace(key) && key.Length < RateLimitingOptions.MinimumPartitionKeyLength))
        {
            failures.Add(Text(nameof(InfrastructureMessages.OptionsRateLimitingPartitionKey)));
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    private string Text(string name) => locale.Text(InfrastructureMessages.ResourceManager, name);
}
