namespace Identity.Application.Features.Passwords;

public sealed record ChangePasswordCommand(Guid UserId, string CurrentPassword, string NewPassword);
