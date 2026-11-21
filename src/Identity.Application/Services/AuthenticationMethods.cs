namespace Identity.Application.Services;

public static class AuthenticationMethods
{
    public const string Password = "pwd";
    public const string OneTimePassword = "otp";
    public const string MultiFactor = "mfa";

    public static readonly IReadOnlyList<string> PasswordOnly = [Password];
    public static readonly IReadOnlyList<string> PasswordAndTotp = [Password, OneTimePassword, MultiFactor];
    public static readonly IReadOnlyList<string> PasswordAndRecoveryCode = [Password, MultiFactor];
}
