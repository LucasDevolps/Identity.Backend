using Identity.Application.Abstractions;
using Identity.Domain.Sessions;
using Identity.Domain.Users;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Identity.Infrastructure.Security;

public static class IdentityClaims
{
    public const string Subject = "sub";
    public const string SessionId = "sid";
    public const string Role = "role";
    public const string AuthenticationMethods = "amr";
    public const string AdministratorRole = "identity-admin";
}

public sealed class JwtAccessTokenIssuer(SigningKeyStore keys, IOptions<JwtOptions> options) : IAccessTokenIssuer
{
    public IssuedAccessToken Issue(User user, Session session, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(session);
        var settings = options.Value;
        var expires = now.AddMinutes(settings.AccessTokenMinutes);
        if (session.AbsoluteExpiresAt < expires)
        {
            expires = session.AbsoluteExpiresAt;
        }

        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            [IdentityClaims.Subject] = user.Id.ToString(),
            [IdentityClaims.SessionId] = session.Id.ToString(),
            [JwtRegisteredClaimNames.Jti] = Guid.NewGuid().ToString("N"),
            [IdentityClaims.AuthenticationMethods] = session.AuthenticationMethodList.ToArray(),
            [JwtRegisteredClaimNames.Aud] = settings.Audiences.Count == 1 ? settings.Audiences[0] : settings.Audiences.ToArray(),
        };
        if (user.IsAdministrator)
        {
            claims[IdentityClaims.Role] = IdentityClaims.AdministratorRole;
        }

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = settings.Issuer,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = expires.UtcDateTime,
            Claims = claims,
            SigningCredentials = keys.SigningCredentials,
            TokenType = JwtOptions.AccessTokenType,
        };
        var handler = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false };
        return new IssuedAccessToken(handler.CreateToken(descriptor), expires);
    }
}

public static class AccessTokenValidation
{
    public static TokenValidationParameters Create(JwtOptions options, SigningKeyStore keys, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(clock);
        return new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = options.Issuer,
            ValidateAudience = true,
            ValidAudiences = options.Audiences,
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = keys.ValidationKeys,
            ValidAlgorithms = keys.Algorithms,
            ValidTypes = [JwtOptions.AccessTokenType],
            RequireSignedTokens = true,
            RequireExpirationTime = true,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromSeconds(options.ClockSkewSeconds),
            NameClaimType = IdentityClaims.Subject,
            RoleClaimType = IdentityClaims.Role,
            LifetimeValidator = (notBefore, expires, _, parameters) =>
            {
                var now = clock.GetUtcNow().UtcDateTime;
                return expires is { } exp && exp.Add(parameters.ClockSkew) > now &&
                       (notBefore is not { } nbf || nbf.Subtract(parameters.ClockSkew) <= now);
            },
        };
    }

    public static JsonWebTokenHandler CreateHandler() => new() { MapInboundClaims = false, MaximumTokenSizeInBytes = 8192 };
}

public sealed class JwtAccessTokenReader(SigningKeyStore keys, IOptions<JwtOptions> options, TimeProvider clock) : IAccessTokenReader
{
    private readonly JsonWebTokenHandler _handler = AccessTokenValidation.CreateHandler();

    public async Task<AccessTokenSubject?> ReadAsync(string token, CancellationToken cancellationToken)
    {
        var result = await _handler.ValidateTokenAsync(token, AccessTokenValidation.Create(options.Value, keys, clock));
        if (!result.IsValid ||
            !Guid.TryParse(result.Claims.TryGetValue(IdentityClaims.Subject, out var sub) ? sub as string : null, out var userId) ||
            !Guid.TryParse(result.Claims.TryGetValue(IdentityClaims.SessionId, out var sid) ? sid as string : null, out var sessionId))
        {
            return null;
        }

        return new AccessTokenSubject(userId, sessionId, new DateTimeOffset(result.SecurityToken.ValidTo, TimeSpan.Zero));
    }
}
