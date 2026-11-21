using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Identity.Infrastructure.Security;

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
