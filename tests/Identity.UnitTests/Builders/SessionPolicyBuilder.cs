using Identity.Domain.Sessions;

namespace Identity.UnitTests.Builders;

public sealed class SessionPolicyBuilder
{
    private TimeSpan _idle = TimeSpan.FromHours(12);
    private TimeSpan _absolute = TimeSpan.FromDays(7);
    private TimeSpan _grace = TimeSpan.FromSeconds(20);

    public SessionPolicyBuilder WithIdleTimeout(TimeSpan idle)
    {
        _idle = idle;
        return this;
    }

    public SessionPolicyBuilder WithAbsoluteLifetime(TimeSpan absolute)
    {
        _absolute = absolute;
        return this;
    }

    public SessionPolicyBuilder WithGrace(TimeSpan grace)
    {
        _grace = grace;
        return this;
    }

    public SessionPolicy Build() => SessionPolicy.Create(_idle, _absolute, _grace);
}
