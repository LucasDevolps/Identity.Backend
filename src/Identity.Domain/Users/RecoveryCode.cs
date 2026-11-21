using Identity.Domain.Resources;

namespace Identity.Domain.Users;

public sealed class RecoveryCode
{
    private RecoveryCode()
    {
    }

    public Guid Id { get; private set; }

    public Guid UserId { get; private set; }

    public byte[] Salt { get; private set; } = [];

    public byte[] Hash { get; private set; } = [];

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset? UsedAt { get; private set; }

    public bool IsUsed => UsedAt is not null;

    public static RecoveryCode Create(Guid userId, byte[] salt, byte[] hash, DateTimeOffset now)
    {
        if (salt.Length < 16 || hash.Length != 32)
        {
            throw new DomainException("invalid_recovery_code", DomainMessages.RecoveryCodeInvalid);
        }

        return new RecoveryCode { Id = Guid.CreateVersion7(now), UserId = userId, Salt = salt, Hash = hash, CreatedAt = now };
    }

    internal void MarkUsed(DateTimeOffset now) => UsedAt = now;
}
