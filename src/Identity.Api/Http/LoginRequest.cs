namespace Identity.Api.Http;

public sealed record LoginRequest(string? Email, string? Password, string? TurnstileToken = null);
