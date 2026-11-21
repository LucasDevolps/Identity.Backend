using Identity.Domain.Sessions;
using Identity.Infrastructure;
using Identity.Infrastructure.Security;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Identity.UnitTests.Security;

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

public sealed class SigningKeyStoreTests
{
    [Fact]
    public void Ec_pkcs8_key_signs_with_es256()
    {
        var store = SigningKeyStore.Load(new JwtOptionsBuilder().Build());

        Assert.Equal("key-a", store.ActiveKeyId);
        Assert.Equal([SecurityAlgorithms.EcdsaSha256], store.Algorithms);
        var jwk = Assert.Single(store.PublicJsonWebKeys);
        Assert.Equal("EC", jwk["kty"]);
        Assert.Equal("P-256", jwk["crv"]);
        Assert.False(jwk.ContainsKey("d"));
    }

    [Fact]
    public void Ec_sec1_key_is_supported() =>
        Assert.Equal("ES256", SigningKeyStore.Load(new JwtOptionsBuilder().WithPrivateKey(TestKeys.EcPrivateSec1()).Build()).SigningCredentials.Algorithm);

    [Fact]
    public void Rsa_pkcs1_key_signs_with_rs256()
    {
        var store = SigningKeyStore.Load(new JwtOptionsBuilder().WithPrivateKey(TestKeys.RsaPrivatePkcs1()).Build());

        Assert.Equal([SecurityAlgorithms.RsaSha256], store.Algorithms);
        var jwk = Assert.Single(store.PublicJsonWebKeys);
        Assert.Equal("RSA", jwk["kty"]);
        Assert.True(jwk.ContainsKey("n"));
        Assert.False(jwk.ContainsKey("d"));
    }

    [Fact]
    public void Rsa_pkcs8_key_is_supported() =>
        Assert.Equal("RS256", SigningKeyStore.Load(new JwtOptionsBuilder().WithPrivateKey(TestKeys.RsaPrivatePkcs8()).Build()).SigningCredentials.Algorithm);

    [Fact]
    public void Small_rsa_key_is_rejected() =>
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(new JwtOptionsBuilder().WithPrivateKey(TestKeys.RsaPrivatePkcs1(1024)).Build()));

    [Fact]
    public void P384_key_is_rejected() =>
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(new JwtOptionsBuilder().WithPrivateKey(TestKeys.EcP384Private()).Build()));

    [Fact]
    public void Public_key_cannot_be_the_signing_key() =>
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(new JwtOptionsBuilder().WithPrivateKey(TestKeys.EcPublic()).Build()));

    [Fact]
    public void Non_pem_value_is_rejected() =>
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(new JwtOptionsBuilder().WithPrivateKey("not a key").Build()));

    [Fact]
    public void Missing_key_id_is_rejected()
    {
        var options = new JwtOptionsBuilder().Build();
        options.SigningKey.KeyId = "";
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(options));
    }

    [Fact]
    public void Missing_key_material_is_rejected()
    {
        var options = new JwtOptionsBuilder().Build();
        options.SigningKey.PrivateKeyPem = null;
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(options));
        options.SigningKey.PrivateKeyPath = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(options));
    }

    [Fact]
    public void Key_is_read_from_file_path()
    {
        var path = Path.GetTempFileName();
        File.WriteAllText(path, TestKeys.EcPrivatePkcs8());
        var options = new JwtOptionsBuilder().Build();
        options.SigningKey.PrivateKeyPem = null;
        options.SigningKey.PrivateKeyPath = path;

        Assert.Equal("key-a", SigningKeyStore.Load(options).ActiveKeyId);
        File.Delete(path);
    }

    [Fact]
    public void Additional_public_keys_are_published_for_rotation()
    {
        var store = SigningKeyStore.Load(new JwtOptionsBuilder()
            .WithAdditionalPublicKey("key-old", TestKeys.EcPublic())
            .WithAdditionalPublicKey("key-rsa", TestKeys.RsaPublic())
            .Build());

        Assert.Equal(["key-a", "key-old", "key-rsa"], store.PublicJsonWebKeys.Select(k => k["kid"]));
        Assert.Equal(3, store.ValidationKeys.Count);
        Assert.Equal(["ES256", "RS256"], store.Algorithms);
    }

    [Fact]
    public void Duplicate_key_ids_are_rejected() =>
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(new JwtOptionsBuilder().WithAdditionalPublicKey("key-a", TestKeys.EcPublic()).Build()));

    [Fact]
    public void Additional_key_must_be_public() =>
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(new JwtOptionsBuilder().WithAdditionalPublicKey("key-b", TestKeys.EcPrivatePkcs8()).Build()));

    [Fact]
    public void Small_additional_rsa_key_is_rejected() =>
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(new JwtOptionsBuilder().WithAdditionalPublicKey("key-b", TestKeys.RsaPublic(1024)).Build()));
}

public sealed class JwtOptionsValidatorTests
{
    private readonly JwtOptionsValidator _validator = new();

    [Fact]
    public void Valid_options_pass() => Assert.True(_validator.Validate(null, new JwtOptionsBuilder().Build()).Succeeded);

    [Fact]
    public void Relative_issuer_fails() => Assert.Contains("Issuer", _validator.Validate(null, new JwtOptionsBuilder().WithIssuer("auth").Build()).FailureMessage);

    [Fact]
    public void Missing_audience_fails() => Assert.Contains("Audiences", _validator.Validate(null, new JwtOptionsBuilder().WithAudiences().Build()).FailureMessage);

    [Fact]
    public void Long_access_token_lifetime_fails() =>
        Assert.Contains("AccessTokenMinutes", _validator.Validate(null, new JwtOptionsBuilder().WithAccessTokenMinutes(120).Build()).FailureMessage);

    [Fact]
    public void Invalid_key_fails() =>
        Assert.False(_validator.Validate(null, new JwtOptionsBuilder().WithPrivateKey("nope").Build()).Succeeded);

    [Fact]
    public void Invalid_clock_skew_fails()
    {
        var options = new JwtOptionsBuilder().Build();
        options.ClockSkewSeconds = 900;
        Assert.Contains("ClockSkewSeconds", _validator.Validate(null, options).FailureMessage);
    }
}

public sealed class AccessTokenTests
{
    private readonly FakeTimeProvider _clock = new(TestClock.Start);

    [Fact]
    public async Task Issued_token_is_validated_and_carries_minimal_claims()
    {
        var options = new JwtOptionsBuilder().WithAudiences("https://api.example.com", "https://reports.example.com").Build();
        var keys = SigningKeyStore.Load(options);
        var user = new UserBuilder().Administrator().Build();
        var (session, _) = Session.Start(user, Hashes.Random(), ["pwd", "otp", "mfa"], null, new SessionPolicyBuilder().Build(), _clock.GetUtcNow());

        var issued = new JwtAccessTokenIssuer(keys, Options.Create(options)).Issue(user, session, _clock.GetUtcNow());
        var subject = await new JwtAccessTokenReader(keys, Options.Create(options), _clock).ReadAsync(issued.Token, CancellationToken.None);

        Assert.Equal(_clock.GetUtcNow().AddMinutes(10), issued.ExpiresAt);
        Assert.Equal(user.Id, subject!.UserId);
        Assert.Equal(session.Id, subject.SessionId);
        var jwt = new JsonWebToken(issued.Token);
        Assert.Equal("at+jwt", jwt.Typ);
        Assert.Equal("key-a", jwt.Kid);
        Assert.Equal("ES256", jwt.Alg);
        Assert.Equal(2, jwt.Audiences.Count());
        Assert.Equal(["pwd", "otp", "mfa"], jwt.Claims.Where(c => c.Type == "amr").Select(c => c.Value));
        Assert.Equal(IdentityClaims.AdministratorRole, jwt.GetClaim("role").Value);
        Assert.False(jwt.TryGetClaim("email", out _));
    }

    [Fact]
    public void Access_token_never_outlives_the_session()
    {
        var options = new JwtOptionsBuilder().Build();
        var user = new UserBuilder().Build();
        var policy = new SessionPolicyBuilder().WithIdleTimeout(TimeSpan.FromMinutes(5)).WithAbsoluteLifetime(TimeSpan.FromMinutes(5)).Build();
        var (session, _) = Session.Start(user, Hashes.Random(), ["pwd"], null, policy, _clock.GetUtcNow());

        var issued = new JwtAccessTokenIssuer(SigningKeyStore.Load(options), Options.Create(options)).Issue(user, session, _clock.GetUtcNow());

        Assert.Equal(session.AbsoluteExpiresAt, issued.ExpiresAt);
        Assert.False(new JsonWebToken(issued.Token).TryGetClaim("role", out _));
    }

    [Fact]
    public async Task Expired_token_is_rejected()
    {
        var (options, keys, token) = IssueToken();
        _clock.Advance(TimeSpan.FromMinutes(11));

        Assert.Null(await new JwtAccessTokenReader(keys, Options.Create(options), _clock).ReadAsync(token, CancellationToken.None));
    }

    [Fact]
    public async Task Token_with_wrong_audience_is_rejected()
    {
        var (options, keys, token) = IssueToken();
        var other = new JwtOptionsBuilder().WithAudiences("https://other.example.com").Build();
        other.SigningKey = options.SigningKey;

        Assert.Null(await new JwtAccessTokenReader(keys, Options.Create(other), _clock).ReadAsync(token, CancellationToken.None));
    }

    [Fact]
    public async Task Token_with_wrong_issuer_is_rejected()
    {
        var (options, keys, token) = IssueToken();
        var other = new JwtOptionsBuilder().WithIssuer("https://evil.example.com").Build();
        other.SigningKey = options.SigningKey;

        Assert.Null(await new JwtAccessTokenReader(keys, Options.Create(other), _clock).ReadAsync(token, CancellationToken.None));
    }

    [Fact]
    public async Task Token_signed_by_another_key_is_rejected()
    {
        var (options, _, token) = IssueToken();
        var otherKeys = SigningKeyStore.Load(new JwtOptionsBuilder().Build());

        Assert.Null(await new JwtAccessTokenReader(otherKeys, Options.Create(options), _clock).ReadAsync(token, CancellationToken.None));
    }

    [Fact]
    public async Task Unsigned_token_is_rejected()
    {
        var (options, keys, _) = IssueToken();
        var unsigned = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = options.Issuer,
            Audience = options.Audiences[0],
            Expires = _clock.GetUtcNow().AddMinutes(5).UtcDateTime,
            Claims = new Dictionary<string, object> { ["sub"] = Guid.NewGuid().ToString(), ["sid"] = Guid.NewGuid().ToString() },
            TokenType = "at+jwt",
        });

        Assert.Null(await new JwtAccessTokenReader(keys, Options.Create(options), _clock).ReadAsync(unsigned, CancellationToken.None));
    }

    [Fact]
    public async Task Token_of_wrong_type_is_rejected()
    {
        var (options, keys, _) = IssueToken();
        var idToken = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = options.Issuer,
            Audience = options.Audiences[0],
            Expires = _clock.GetUtcNow().AddMinutes(5).UtcDateTime,
            Claims = new Dictionary<string, object> { ["sub"] = Guid.NewGuid().ToString(), ["sid"] = Guid.NewGuid().ToString() },
            SigningCredentials = keys.SigningCredentials,
        });

        Assert.Null(await new JwtAccessTokenReader(keys, Options.Create(options), _clock).ReadAsync(idToken, CancellationToken.None));
    }

    [Fact]
    public async Task Garbage_is_rejected()
    {
        var (options, keys, _) = IssueToken();
        Assert.Null(await new JwtAccessTokenReader(keys, Options.Create(options), _clock).ReadAsync("not-a-jwt", CancellationToken.None));
    }

    private (JwtOptions Options, SigningKeyStore Keys, string Token) IssueToken()
    {
        var options = new JwtOptionsBuilder().Build();
        var keys = SigningKeyStore.Load(options);
        var user = new UserBuilder().Build();
        var (session, _) = Session.Start(user, Hashes.Random(), ["pwd"], null, new SessionPolicyBuilder().Build(), _clock.GetUtcNow());
        return (options, keys, new JwtAccessTokenIssuer(keys, Options.Create(options)).Issue(user, session, _clock.GetUtcNow()).Token);
    }
}
