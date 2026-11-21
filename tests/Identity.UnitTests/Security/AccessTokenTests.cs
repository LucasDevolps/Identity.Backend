using Identity.Domain.Sessions;
using Identity.Infrastructure.Security;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Identity.UnitTests.Builders;

namespace Identity.UnitTests.Security;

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
