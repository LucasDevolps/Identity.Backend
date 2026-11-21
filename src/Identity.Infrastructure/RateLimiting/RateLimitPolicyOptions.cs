namespace Identity.Infrastructure.RateLimiting;

public sealed class RateLimitPolicyOptions
{
    public int PermitLimit { get; set; }

    public int WindowSeconds { get; set; }

    public RedisFailureMode? RedisFailureMode { get; set; }
}
