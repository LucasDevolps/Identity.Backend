namespace Identity.Application.Features.Authentication;

public sealed record VerifyMfaCommand(string ChallengeToken, string? Code, string? RecoveryCode);
