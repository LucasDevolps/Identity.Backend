using Identity.Domain.Resources;
using Identity.Domain.Users;

namespace Identity.Domain.Mfa;

public sealed class MfaChallenge
{
    private MfaChallenge()
    {
    }

    public Guid Id { get; private set; }

    public Guid UserId { get; private set; }

    public byte[] TokenHash { get; private set; } = [];

    public MfaChallengeKind Kind { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset ExpiresAt { get; private set; }

    public int Attempts { get; private set; }

    public DateTimeOffset? ConsumedAt { get; private set; }

    public long SecurityStampAtIssue { get; private set; }

    public static MfaChallenge Issue(User user, byte[] tokenHash, MfaChallengeKind kind, TimeSpan lifetime, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (tokenHash.Length != 32 || lifetime <= TimeSpan.Zero)
        {
            throw new DomainException("invalid_mfa_challenge", DomainMessages.MfaChallengeInvalid);
        }

        return new MfaChallenge
        {
            Id = Guid.CreateVersion7(now),
            UserId = user.Id,
            TokenHash = tokenHash,
            Kind = kind,
            CreatedAt = now,
            ExpiresAt = now + lifetime,
            SecurityStampAtIssue = user.SecurityStamp,
        };
    }

    public bool IsUsableFor(User user, MfaChallengeKind kind, int maxAttempts, DateTimeOffset now) =>
        user is not null && user.Id == UserId && user.IsActive && Kind == kind && ConsumedAt is null &&
        now < ExpiresAt && Attempts < maxAttempts && user.SecurityStamp == SecurityStampAtIssue;

    public void RegisterFailedAttempt() => Attempts++;

    public void Consume(DateTimeOffset now)
    {
        if (ConsumedAt is not null)
        {
            throw new DomainException("mfa_challenge_consumed", DomainMessages.MfaChallengeConsumed);
        }

        ConsumedAt = now;
    }
}
