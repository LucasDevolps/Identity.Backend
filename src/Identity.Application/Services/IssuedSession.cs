namespace Identity.Application.Services;

public sealed record IssuedSession(
    Guid SessionId,
    Guid UserId,
    string AccessToken,
    DateTimeOffset AccessTokenExpiresAt,
    string RefreshToken,
    DateTimeOffset RefreshTokenExpiresAt);
