using Identity.Domain.Users;

namespace Identity.UnitTests.Builders;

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
