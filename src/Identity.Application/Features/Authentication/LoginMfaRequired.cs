using Identity.Application.Services;

namespace Identity.Application.Features.Authentication;

public sealed record LoginMfaRequired(IssuedChallenge Challenge) : LoginOutcome;
