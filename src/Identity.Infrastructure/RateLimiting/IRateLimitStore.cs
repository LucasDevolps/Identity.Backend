namespace Identity.Infrastructure.RateLimiting;

public interface IRateLimitStore
{
    Task<RateLimitDecision> HitAsync(string policy, string partition, int permitLimit, TimeSpan window, CancellationToken cancellationToken);
}
