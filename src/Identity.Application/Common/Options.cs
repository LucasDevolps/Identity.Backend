using Identity.Domain.Sessions;
using Identity.Domain.Users;

namespace Identity.Application.Common;

public sealed class SessionLifetimeOptions
{
    public const string SectionName = "Session";

    public int IdleTimeoutMinutes { get; set; } = 720;

    public int AbsoluteLifetimeMinutes { get; set; } = 10080;

    public int RefreshReuseGraceSeconds { get; set; } = 20;

    public SessionPolicy ToPolicy() => SessionPolicy.Create(
        TimeSpan.FromMinutes(IdleTimeoutMinutes),
        TimeSpan.FromMinutes(AbsoluteLifetimeMinutes),
        TimeSpan.FromSeconds(RefreshReuseGraceSeconds));
}

public sealed class LockoutOptions
{
    public const string SectionName = "Lockout";

    public int MaxFailedAttempts { get; set; } = 5;

    public int FailureWindowMinutes { get; set; } = 15;

    public int LockoutMinutes { get; set; } = 15;

    public LockoutPolicy ToPolicy() => LockoutPolicy.Create(
        MaxFailedAttempts,
        TimeSpan.FromMinutes(FailureWindowMinutes),
        TimeSpan.FromMinutes(LockoutMinutes));
}

public sealed class MfaOptions
{
    public const string SectionName = "Mfa";

    public bool RequiredForAdministrators { get; set; } = true;

    public string Issuer { get; set; } = "Identity";

    public int ChallengeMinutes { get; set; } = 5;

    public int MaxAttempts { get; set; } = 5;

    public int AllowedTimeStepDrift { get; set; } = 1;
}

public sealed class PasswordPolicyOptions
{
    public const string SectionName = "PasswordPolicy";

    public int MinLength { get; set; } = 12;

    public int MaxLength { get; set; } = 128;
}

public sealed class PasswordResetOptions
{
    public const string SectionName = "PasswordReset";

    public int TokenMinutes { get; set; } = 15;

    public int ActivationTokenHours { get; set; } = 72;

    public string ResetLinkTemplate { get; set; } = string.Empty;

    public string ActivationLinkTemplate { get; set; } = string.Empty;

    public string ProductName { get; set; } = "Identity";
}
