using Identity.Domain.Resources;

namespace Identity.Domain.Sessions;

public sealed class RefreshToken
{
    private RefreshToken()
    {
    }

    public Guid Id { get; private set; }

    public Guid SessionId { get; private set; }

    public byte[] TokenHash { get; private set; } = [];

    public int Generation { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset? ConsumedAt { get; private set; }

    internal static RefreshToken Create(Guid sessionId, byte[] tokenHash, int generation, DateTimeOffset now)
    {
        if (tokenHash.Length != 32)
        {
            throw new DomainException("invalid_refresh_token", DomainMessages.RefreshTokenHash);
        }

        return new RefreshToken
        {
            Id = Guid.CreateVersion7(now),
            SessionId = sessionId,
            TokenHash = tokenHash,
            Generation = generation,
            CreatedAt = now,
        };
    }

    internal void MarkConsumed(DateTimeOffset now) => ConsumedAt ??= now;
}
