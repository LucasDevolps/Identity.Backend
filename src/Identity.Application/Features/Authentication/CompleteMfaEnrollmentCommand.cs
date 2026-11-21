namespace Identity.Application.Features.Authentication;

public sealed record CompleteMfaEnrollmentCommand(string ChallengeToken, string Code);
