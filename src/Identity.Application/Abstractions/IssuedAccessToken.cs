namespace Identity.Application.Abstractions;

public sealed record IssuedAccessToken(string Token, DateTimeOffset ExpiresAt);
