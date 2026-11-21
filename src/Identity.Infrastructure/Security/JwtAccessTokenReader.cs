using Identity.Application.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;

namespace Identity.Infrastructure.Security;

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
