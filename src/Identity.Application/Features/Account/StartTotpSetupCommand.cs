namespace Identity.Application.Features.Account;

public sealed record StartTotpSetupCommand(Guid UserId, string Password);
