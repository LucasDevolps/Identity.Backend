namespace Identity.Application.Abstractions;

public sealed record AccessTokenSubject(Guid UserId, Guid SessionId, DateTimeOffset ExpiresAt);
