using Identity.Application.Services;

namespace Identity.Application.Features.Authentication;

public sealed record LoginMfaEnrollmentRequired(IssuedChallenge Challenge) : LoginOutcome;
