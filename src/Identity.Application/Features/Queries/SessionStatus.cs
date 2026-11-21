namespace Identity.Application.Features.Queries;

public sealed record SessionStatus(bool Active, Guid? UserId, Guid? SessionId, DateTimeOffset? ExpiresAt);
