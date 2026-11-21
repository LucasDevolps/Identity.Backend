namespace Identity.Application.Features.Passwords;

public sealed record ResetPasswordCommand(string Token, string NewPassword);
