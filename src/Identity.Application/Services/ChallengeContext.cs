using Identity.Domain.Mfa;
using Identity.Domain.Users;

namespace Identity.Application.Services;

public sealed record ChallengeContext(MfaChallenge Challenge, User User);
