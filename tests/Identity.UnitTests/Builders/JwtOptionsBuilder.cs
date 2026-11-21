using Identity.Infrastructure.Security;
using Identity.UnitTests.Security;

namespace Identity.UnitTests.Builders;

public sealed class JwtOptionsBuilder
{
    private readonly JwtOptions _options = new()
    {
        Issuer = "https://auth.example.com",
        Audiences = ["https://api.example.com"],
        SigningKey = new SigningKeyOptions { KeyId = "key-a", PrivateKeyPem = TestKeys.EcPrivatePkcs8() },
    };

    public JwtOptionsBuilder WithPrivateKey(string pem)
    {
        _options.SigningKey.PrivateKeyPem = pem;
        return this;
    }

    public JwtOptionsBuilder WithIssuer(string issuer)
    {
        _options.Issuer = issuer;
        return this;
    }

    public JwtOptionsBuilder WithAudiences(params string[] audiences)
    {
        _options.Audiences = [.. audiences];
        return this;
    }

    public JwtOptionsBuilder WithAdditionalPublicKey(string keyId, string pem)
    {
        _options.AdditionalPublicKeys.Add(new PublicKeyOptions { KeyId = keyId, PublicKeyPem = pem });
        return this;
    }

    public JwtOptionsBuilder WithAccessTokenMinutes(int minutes)
    {
        _options.AccessTokenMinutes = minutes;
        return this;
    }

    public JwtOptions Build() => _options;
}
