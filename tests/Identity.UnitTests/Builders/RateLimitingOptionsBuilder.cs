using Identity.Infrastructure.RateLimiting;

namespace Identity.UnitTests.Builders;

public sealed class RateLimitingOptionsBuilder
{
    private readonly RateLimitingOptions _options = new()
    {
        PartitionKey = new string('k', RateLimitingOptions.MinimumPartitionKeyLength),
        Policies = new Dictionary<string, RateLimitPolicyOptions>(StringComparer.OrdinalIgnoreCase)
        {
            [RateLimitPolicies.Login] = new() { PermitLimit = 10, WindowSeconds = 60 },
            [RateLimitPolicies.Refresh] = new() { PermitLimit = 60, WindowSeconds = 60, RedisFailureMode = RedisFailureMode.FailOpen },
        },
    };

    public RateLimitingOptionsBuilder Disabled()
    {
        _options.Enabled = false;
        return this;
    }

    public RateLimitingOptionsBuilder WithFailureMode(RedisFailureMode mode)
    {
        _options.RedisFailureMode = mode;
        return this;
    }

    public RateLimitingOptionsBuilder WithPolicy(string name, int permitLimit, int windowSeconds, RedisFailureMode? mode = null)
    {
        _options.Policies[name] = new RateLimitPolicyOptions { PermitLimit = permitLimit, WindowSeconds = windowSeconds, RedisFailureMode = mode };
        return this;
    }

    public RateLimitingOptionsBuilder WithPartitionKey(string? key)
    {
        _options.PartitionKey = key;
        return this;
    }

    public RateLimitingOptions Build() => _options;
}
