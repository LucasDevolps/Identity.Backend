using Identity.Api.Http;

namespace Identity.UnitTests.Builders;

public sealed class CreateUserRequestBuilder
{
    private string? _email = "new.user@example.com";
    private string? _displayName = "New User";
    private bool _administrator;

    public CreateUserRequestBuilder WithEmail(string? email)
    {
        _email = email;
        return this;
    }

    public CreateUserRequestBuilder WithDisplayName(string? displayName)
    {
        _displayName = displayName;
        return this;
    }

    public CreateUserRequestBuilder AsAdministrator()
    {
        _administrator = true;
        return this;
    }

    public CreateUserRequest Build() => new(_email, _displayName, _administrator);
}
