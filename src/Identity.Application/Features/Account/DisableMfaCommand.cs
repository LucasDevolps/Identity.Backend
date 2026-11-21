namespace Identity.Application.Features.Account;

public sealed record DisableMfaCommand(Guid UserId, string Password, string Code);
