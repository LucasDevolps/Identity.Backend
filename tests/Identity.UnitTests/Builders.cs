using Identity.Domain.Sessions;
using Identity.Domain.Users;

namespace Identity.UnitTests;

public static class TestClock
{
    public static readonly DateTimeOffset Start = new(2026, 11, 20, 12, 0, 0, TimeSpan.Zero);
}

public sealed class UserBuilder
{
    private string _email = "ana.souza@example.com";
    private string _displayName = "Ana Souza";
    private bool _administrator;
    private string? _passwordHash = "hash-v1";
    private bool _disabled;
    private DateTimeOffset _now = TestClock.Start;

    public UserBuilder WithEmail(string email)
    {
        _email = email;
        return this;
    }

    public UserBuilder WithDisplayName(string displayName)
    {
        _displayName = displayName;
        return this;
    }

    public UserBuilder Administrator()
    {
        _administrator = true;
        return this;
    }

    public UserBuilder WithoutPassword()
    {
        _passwordHash = null;
        return this;
    }

    public UserBuilder Disabled()
    {
        _disabled = true;
        return this;
    }

    public UserBuilder At(DateTimeOffset now)
    {
        _now = now;
        return this;
    }

    public User Build()
    {
        var user = User.Create(EmailAddress.Create(_email), _displayName, _administrator, _now);
        if (_passwordHash is not null)
        {
            user.SetPassword(_passwordHash, _now);
        }

        if (_disabled)
        {
            user.Disable(_now);
        }

        return user;
    }
}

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

public static class Hashes
{
    public static byte[] Random() => System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
}
