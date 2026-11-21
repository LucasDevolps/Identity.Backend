namespace Identity.Domain.Sessions;

public static class RevocationReasons
{
    public const string Logout = "logout";
    public const string LogoutAll = "logout-all";
    public const string RefreshTokenReuse = "refresh-token-reuse";
    public const string SecurityStampChanged = "security-stamp-changed";
    public const string UserDisabled = "user-disabled";
    public const string PasswordChanged = "password-changed";
    public const string PasswordReset = "password-reset";
    public const string AdministratorRevoked = "administrator-revoked";
    public const string MfaDisabled = "mfa-disabled";
}
