namespace Identity.Infrastructure.RateLimiting;

public sealed record RateLimitDecision(bool Allowed, TimeSpan RetryAfter, bool StoreUnavailable);
