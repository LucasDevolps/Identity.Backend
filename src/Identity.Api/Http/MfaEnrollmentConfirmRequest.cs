namespace Identity.Api.Http;

public sealed record MfaEnrollmentConfirmRequest(string? MfaToken, string? Code);
