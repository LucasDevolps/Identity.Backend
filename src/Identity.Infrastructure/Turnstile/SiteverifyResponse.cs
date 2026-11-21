using System.Text.Json.Serialization;

namespace Identity.Infrastructure.Turnstile;

public sealed record SiteverifyResponse(
    [property: JsonPropertyName("success")] bool Success,
    [property: JsonPropertyName("hostname")] string? Hostname,
    [property: JsonPropertyName("action")] string? Action,
    [property: JsonPropertyName("error-codes")] IReadOnlyList<string>? ErrorCodes);
