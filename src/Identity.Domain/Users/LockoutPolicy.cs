namespace Identity.Domain.Users;

public sealed record LockoutPolicy(int MaxFailedAttempts, TimeSpan FailureWindow, TimeSpan LockoutDuration)
{
    public static LockoutPolicy Create(int maxFailedAttempts, TimeSpan failureWindow, TimeSpan lockoutDuration)
    {
        if (maxFailedAttempts < 1)
        {
            throw new DomainException("invalid_lockout_policy", "At least one failed attempt must be allowed.");
        }

        if (failureWindow <= TimeSpan.Zero || lockoutDuration <= TimeSpan.Zero)
        {
            throw new DomainException("invalid_lockout_policy", "Lockout windows must be positive.");
        }

        return new LockoutPolicy(maxFailedAttempts, failureWindow, lockoutDuration);
    }
}
