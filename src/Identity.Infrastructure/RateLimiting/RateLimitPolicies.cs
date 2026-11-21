namespace Identity.Infrastructure.RateLimiting;

public static class RateLimitPolicies
{
    public const string Login = "login";
    public const string Mfa = "mfa";
    public const string Refresh = "refresh";
    public const string PasswordForgot = "password-forgot";
    public const string PasswordReset = "password-reset";
    public const string PasswordChange = "password-change";

    public static readonly IReadOnlyDictionary<string, (int PermitLimit, int WindowSeconds)> Defaults =
        new Dictionary<string, (int, int)>(StringComparer.OrdinalIgnoreCase)
        {
            [Login] = (10, 60),
            [Mfa] = (10, 60),
            [Refresh] = (60, 60),
            [PasswordForgot] = (5, 900),
            [PasswordReset] = (10, 900),
            [PasswordChange] = (5, 900),
        };

    public static readonly IReadOnlyDictionary<string, RedisFailureMode> DefaultFailureModes =
        new Dictionary<string, RedisFailureMode>(StringComparer.OrdinalIgnoreCase)
        {
            [Refresh] = RedisFailureMode.FailOpen,
        };
}
