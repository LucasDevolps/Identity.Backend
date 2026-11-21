namespace Identity.Api.Http;

public sealed record SessionValidationResponse(bool Active, string? Sub, string? Sid, DateTimeOffset? Exp);
