namespace Identity.Api.Http;

public sealed record MfaVerifyRequest(string? MfaToken, string? Code, string? RecoveryCode);
