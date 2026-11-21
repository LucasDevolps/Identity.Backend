namespace Identity.Application.Features.Administration;

public sealed record SetUserStatusCommand(Guid UserId, Guid ActorUserId);
