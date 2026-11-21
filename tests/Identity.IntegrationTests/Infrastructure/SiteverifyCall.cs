namespace Identity.IntegrationTests.Infrastructure;

public sealed record SiteverifyCall(Uri Url, string? ContentType, string? Secret, string? Response, string? RemoteIp, string? IdempotencyKey);
