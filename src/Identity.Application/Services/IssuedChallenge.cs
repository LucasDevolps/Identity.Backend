namespace Identity.Application.Services;

public sealed record IssuedChallenge(string Token, DateTimeOffset ExpiresAt);
