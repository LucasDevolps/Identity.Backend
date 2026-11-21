namespace Identity.Application.Common;

public static class ErrorCodes
{
    public const string InvalidCredentials = "invalid_credentials";
    public const string InvalidRequest = "invalid_request";
    public const string InvalidToken = "invalid_token";
    public const string InvalidCode = "invalid_code";
    public const string PasswordPolicy = "password_policy";
    public const string NotFound = "not_found";
    public const string EmailInUse = "email_in_use";
    public const string LastAdministrator = "last_administrator";
    public const string CannotTargetSelf = "cannot_target_self";
    public const string Conflict = "conflict";
    public const string MfaAlreadyEnabled = "mfa_already_enabled";
    public const string MfaNotEnabled = "mfa_not_enabled";
    public const string MfaEnrollmentNotStarted = "mfa_enrollment_not_started";
    public const string MfaRequiredForAdministrators = "mfa_required_for_administrators";
    public const string AdministratorExists = "administrator_exists";
    public const string SessionInvalid = "session_invalid";
    public const string CsrfInvalid = "csrf_invalid";
    public const string RateLimited = "rate_limited";
    public const string RateLimitUnavailable = "rate_limit_unavailable";
    public const string TurnstileFailed = "turnstile_failed";
    public const string TurnstileUnavailable = "turnstile_unavailable";
    public const string Unauthorized = "unauthorized";
    public const string Forbidden = "forbidden";
    public const string MethodNotAllowed = "method_not_allowed";
    public const string UnsupportedMediaType = "unsupported_media_type";
    public const string InternalError = "internal_error";
    public const string Error = "error";
}
