namespace Identity.Application.Features.Account;

public sealed record RegenerateRecoveryCodesCommand(Guid UserId, string Code);
