namespace Identity.Application.Features.Account;

public sealed record ConfirmTotpSetupCommand(Guid UserId, string Code);
