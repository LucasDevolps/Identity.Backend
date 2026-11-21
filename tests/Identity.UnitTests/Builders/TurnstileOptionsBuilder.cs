using Identity.Infrastructure.Turnstile;

namespace Identity.UnitTests.Builders;

public sealed class TurnstileOptionsBuilder
{
    private readonly TurnstileOptions _options = new()
    {
        Enabled = true,
        SecretKey = "0x4AAAAAAA-real-looking-secret",
        ExpectedAction = "login",
        ExpectedHostnames = ["app.example.com"],
    };

    public TurnstileOptionsBuilder Disabled()
    {
        _options.Enabled = false;
        return this;
    }

    public TurnstileOptionsBuilder WithSecret(string? secret)
    {
        _options.SecretKey = secret;
        return this;
    }

    public TurnstileOptionsBuilder WithSecretFile(string path)
    {
        _options.SecretKey = null;
        _options.SecretKeyPath = path;
        return this;
    }

    public TurnstileOptionsBuilder WithSiteverifyUrl(string url)
    {
        _options.SiteverifyUrl = url;
        return this;
    }

    public TurnstileOptionsBuilder WithTimeout(int seconds)
    {
        _options.TimeoutSeconds = seconds;
        return this;
    }

    public TurnstileOptionsBuilder WithoutExpectations()
    {
        _options.ExpectedAction = null;
        _options.ExpectedHostnames = [];
        return this;
    }

    public TurnstileOptionsBuilder AllowingTestKeys()
    {
        _options.AllowTestKeys = true;
        return this;
    }

    public TurnstileOptions Build() => _options;
}
