using Identity.Domain.Resources;

namespace Identity.Domain.Sessions;

public sealed record SessionPolicy(TimeSpan IdleTimeout, TimeSpan AbsoluteLifetime, TimeSpan RefreshReuseGrace)
{
    public static SessionPolicy Create(TimeSpan idleTimeout, TimeSpan absoluteLifetime, TimeSpan refreshReuseGrace)
    {
        if (idleTimeout <= TimeSpan.Zero || absoluteLifetime <= TimeSpan.Zero)
        {
            throw new DomainException("invalid_session_policy", DomainMessages.SessionLifetimesPositive);
        }

        if (idleTimeout > absoluteLifetime)
        {
            throw new DomainException("invalid_session_policy", DomainMessages.SessionIdleExceedsAbsolute);
        }

        if (refreshReuseGrace < TimeSpan.Zero || refreshReuseGrace > TimeSpan.FromMinutes(2))
        {
            throw new DomainException("invalid_session_policy", DomainMessages.SessionGraceRange);
        }

        return new SessionPolicy(idleTimeout, absoluteLifetime, refreshReuseGrace);
    }
}
