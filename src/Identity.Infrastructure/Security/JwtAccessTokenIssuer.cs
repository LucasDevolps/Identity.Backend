using Identity.Application.Abstractions;
using Identity.Domain.Sessions;
using Identity.Domain.Users;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Identity.Infrastructure.Security;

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
