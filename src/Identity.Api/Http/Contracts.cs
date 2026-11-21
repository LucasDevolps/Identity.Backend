using Identity.Application.Services;

namespace Identity.Api.Http;

public sealed record LoginRequest(string? Email, string? Password);

public sealed record MfaVerifyRequest(string? MfaToken, string? Code, string? RecoveryCode);

public sealed record MfaTokenRequest(string? MfaToken);

public sealed record MfaEnrollmentConfirmRequest(string? MfaToken, string? Code);

public sealed record ChangePasswordRequest(string? CurrentPassword, string? NewPassword);

public sealed record ForgotPasswordRequest(string? Email);

public sealed record ResetPasswordRequest(string? Token, string? NewPassword);

public sealed record PasswordConfirmationRequest(string? Password);

public sealed record CodeRequest(string? Code);

public sealed record DisableMfaRequest(string? Password, string? Code);

public sealed record CreateUserRequest(string? Email, string? DisplayName, bool IsAdministrator);

public sealed record SessionValidationRequest(string? AccessToken);

public sealed record CsrfResponse(string CsrfToken);

public sealed record AcceptedResponse(string Message);

public sealed record TotpSetupResponse(string Secret, string OtpauthUri);

public sealed record RecoveryCodesResponse(IReadOnlyList<string> RecoveryCodes);

public sealed record SessionValidationResponse(bool Active, string? Sub, string? Sid, DateTimeOffset? Exp);

public sealed record AuthResponse(
    string Status,
    string? AccessToken = null,
    string? TokenType = null,
    DateTimeOffset? ExpiresAt = null,
    string? MfaToken = null,
    DateTimeOffset? MfaTokenExpiresAt = null,
    IReadOnlyList<string>? RecoveryCodes = null)
{
    public static AuthResponse Authenticated(IssuedSession session, IReadOnlyList<string>? recoveryCodes = null) =>
        new("authenticated", session.AccessToken, "Bearer", session.AccessTokenExpiresAt, RecoveryCodes: recoveryCodes);

    public static AuthResponse Challenge(string status, IssuedChallenge challenge) =>
        new(status, MfaToken: challenge.Token, MfaTokenExpiresAt: challenge.ExpiresAt);
}

public static class RequestLimits
{
    public const int MaxEmailLength = 254;
    public const int MaxSecretLength = 1024;
    public const int MaxCodeLength = 64;

    public static bool IsPresent(string? value, int maxLength) => !string.IsNullOrEmpty(value) && value.Length <= maxLength;
}
