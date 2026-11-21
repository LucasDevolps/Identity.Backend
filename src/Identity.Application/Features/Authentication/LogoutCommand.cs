namespace Identity.Application.Features.Authentication;

public sealed record LogoutCommand(string? RefreshToken, Guid? SessionId, Guid? UserId);
