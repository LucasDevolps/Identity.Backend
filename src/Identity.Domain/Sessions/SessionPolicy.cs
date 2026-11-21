namespace Identity.Domain.Sessions;

public sealed record SessionPolicy(TimeSpan IdleTimeout, TimeSpan AbsoluteLifetime, TimeSpan RefreshReuseGrace)
{
    public static SessionPolicy Create(TimeSpan idleTimeout, TimeSpan absoluteLifetime, TimeSpan refreshReuseGrace)
    {
        if (idleTimeout <= TimeSpan.Zero || absoluteLifetime <= TimeSpan.Zero)
        {
            throw new DomainException("invalid_session_policy", "Session lifetimes must be positive.");
        }

        if (idleTimeout > absoluteLifetime)
        {
            throw new DomainException("invalid_session_policy", "The idle timeout cannot exceed the absolute lifetime.");
        }

        if (refreshReuseGrace < TimeSpan.Zero || refreshReuseGrace > TimeSpan.FromMinutes(2))
        {
            throw new DomainException("invalid_session_policy", "The refresh reuse grace must be between zero and two minutes.");
        }

        return new SessionPolicy(idleTimeout, absoluteLifetime, refreshReuseGrace);
    }
}
