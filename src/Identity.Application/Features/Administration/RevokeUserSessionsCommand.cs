namespace Identity.Application.Features.Administration;

public sealed record RevokeUserSessionsCommand(Guid UserId, Guid ActorUserId);
