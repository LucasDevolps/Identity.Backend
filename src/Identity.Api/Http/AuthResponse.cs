using Identity.Application.Services;

namespace Identity.Api.Http;

public sealed record AuthResponse(
    string Status,
    string? AccessToken = null,
    string? TokenType = null,
    DateTimeOffset? ExpiresAt = null,
    string? MfaToken = null,
    DateTimeOffset? MfaTokenExpiresAt = null,
    IReadOnlyList<string>? RecoveryCodes = null)
{
    public static AuthResponse Authenticated(IssuedSession session, IReadOnlyList<string>? recoveryCodes = null) =>
        new("authenticated", session.AccessToken, "Bearer", session.AccessTokenExpiresAt, RecoveryCodes: recoveryCodes);

    public static AuthResponse Challenge(string status, IssuedChallenge challenge) =>
        new(status, MfaToken: challenge.Token, MfaTokenExpiresAt: challenge.ExpiresAt);
}
