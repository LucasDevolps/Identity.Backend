namespace Identity.Application.Features.Authentication;

public sealed record BeginMfaEnrollmentCommand(string ChallengeToken);
