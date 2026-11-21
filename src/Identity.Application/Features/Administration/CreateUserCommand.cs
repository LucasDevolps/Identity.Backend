namespace Identity.Application.Features.Administration;

public sealed record CreateUserCommand(string Email, string DisplayName, bool IsAdministrator, Guid ActorUserId);
