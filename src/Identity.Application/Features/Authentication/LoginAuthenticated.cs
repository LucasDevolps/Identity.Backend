using Identity.Application.Services;

namespace Identity.Application.Features.Authentication;

public sealed record LoginAuthenticated(IssuedSession Session) : LoginOutcome;
