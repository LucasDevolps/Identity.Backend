using Identity.Domain.Users;

namespace Identity.Domain.Recovery;

public enum PasswordTokenPurpose
{
    Reset = 1,
    Activation = 2,
}

public sealed class PasswordResetToken
{
    private PasswordResetToken()
    {
    }

    public Guid Id { get; private set; }

    public Guid UserId { get; private set; }

    public byte[] TokenHash { get; private set; } = [];

    public PasswordTokenPurpose Purpose { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset ExpiresAt { get; private set; }

    public DateTimeOffset? ConsumedAt { get; private set; }

    public long SecurityStampAtIssue { get; private set; }

    public static PasswordResetToken Issue(User user, byte[] tokenHash, PasswordTokenPurpose purpose, TimeSpan lifetime, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (tokenHash.Length != 32)
        {
            throw new DomainException("invalid_reset_token", "Reset tokens are stored as SHA-256 hashes.");
        }

        if (lifetime <= TimeSpan.Zero)
        {
            throw new DomainException("invalid_reset_token", "Reset tokens need a positive lifetime.");
        }

        return new PasswordResetToken
        {
            Id = Guid.CreateVersion7(now),
            UserId = user.Id,
            TokenHash = tokenHash,
            Purpose = purpose,
            CreatedAt = now,
            ExpiresAt = now + lifetime,
            SecurityStampAtIssue = user.SecurityStamp,
        };
    }

    public bool IsUsableFor(User user, DateTimeOffset now) =>
        user is not null && user.Id == UserId && user.IsActive && ConsumedAt is null && now < ExpiresAt && user.SecurityStamp == SecurityStampAtIssue;

    public void Consume(DateTimeOffset now)
    {
        if (ConsumedAt is not null)
        {
            throw new DomainException("reset_token_consumed", "The token was already used.");
        }

        ConsumedAt = now;
    }
}
