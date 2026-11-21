namespace Identity.Infrastructure.RateLimiting;

internal sealed class RateLimitCounter
{
    public int Count { get; set; }

    public DateTimeOffset ResetAt { get; set; }
}
