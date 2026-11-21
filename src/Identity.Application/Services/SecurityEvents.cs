namespace Identity.Application.Services;

public static class SecurityEvents
{
    public const string Login = "login";
    public const string LoginMfa = "login.mfa";
    public const string Lockout = "lockout";
    public const string Refresh = "refresh";
    public const string Logout = "logout";
    public const string LogoutAll = "logout.all";
    public const string SessionsRevoked = "sessions.revoked";
    public const string PasswordChanged = "password.changed";
    public const string PasswordForgot = "password.forgot";
    public const string PasswordReset = "password.reset";
    public const string MfaEnrollment = "mfa.enrollment";
    public const string MfaDisabled = "mfa.disabled";
    public const string MfaRecoveryCodes = "mfa.recovery_codes";
    public const string UserCreated = "user.created";
    public const string UserDisabled = "user.disabled";
    public const string UserEnabled = "user.enabled";
    public const string AdministratorBootstrap = "administrator.bootstrap";
}
