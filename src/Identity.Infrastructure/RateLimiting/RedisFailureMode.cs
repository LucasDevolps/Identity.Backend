namespace Identity.Infrastructure.RateLimiting;

public enum RedisFailureMode
{
    FailClosed = 0,
    FailOpen = 1,
    LocalFallback = 2,
}
