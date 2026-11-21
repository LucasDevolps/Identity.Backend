using Identity.Api.Http;

namespace Identity.UnitTests.Builders;

public sealed class LoginRequestBuilder
{
    private string? _email = "ana@example.com";
    private string? _password = "Correct horse battery 42";

    public LoginRequestBuilder WithEmail(string? email)
    {
        _email = email;
        return this;
    }

    public LoginRequestBuilder WithPassword(string? password)
    {
        _password = password;
        return this;
    }

    public LoginRequest Build() => new(_email, _password);
}
