namespace Identity.Infrastructure.RateLimiting;

public sealed class RateLimitingOptions
{
    public const string SectionName = "RateLimiting";
    public const int MinimumPartitionKeyLength = 32;
    public static readonly TimeSpan UnavailableRetryAfter = TimeSpan.FromSeconds(30);

    public bool Enabled { get; set; } = true;

    public RedisFailureMode RedisFailureMode { get; set; } = RedisFailureMode.FailClosed;

    public string? PartitionKey { get; set; }

    public Dictionary<string, RateLimitPolicyOptions> Policies { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public RedisFailureMode FailureModeFor(string policy)
    {
        if (string.Equals(policy, RateLimitPolicies.Login, StringComparison.OrdinalIgnoreCase))
        {
            return RedisFailureMode.FailClosed;
        }

        return Policies.TryGetValue(policy, out var limits) && limits.RedisFailureMode is { } configured
            ? configured
            : RedisFailureMode;
    }
}
