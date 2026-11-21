namespace Identity.Infrastructure.RateLimiting;

public enum RedisFailureMode
{
    LocalFallback,
    FailClosed,
    FailOpen,
}
