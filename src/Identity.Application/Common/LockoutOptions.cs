using Identity.Domain.Users;

namespace Identity.Application.Common;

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
