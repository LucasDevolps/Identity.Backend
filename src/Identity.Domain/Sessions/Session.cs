using Identity.Domain.Users;

namespace Identity.Domain.Sessions;

public enum RefreshOutcome
{
    Rotated,
    ReissuedWithinGrace,
    SessionInactive,
    ReuseDetected,
}

public sealed record RefreshResult(RefreshOutcome Outcome, RefreshToken? Token)
{
    public bool Succeeded => Token is not null;
}

public sealed class Session
{
    public const int UserAgentMaxLength = 256;

    private Session()
    {
    }

    public Guid Id { get; private set; }

    public Guid UserId { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset LastRefreshedAt { get; private set; }

    public DateTimeOffset AbsoluteExpiresAt { get; private set; }

    public int IdleTimeoutSeconds { get; private set; }

    public DateTimeOffset? RevokedAt { get; private set; }

    public string? RevocationReason { get; private set; }

    public long SecurityStamp { get; private set; }

    public int CurrentGeneration { get; private set; }

    public DateTimeOffset? LastRotatedAt { get; private set; }

    public string AuthenticationMethods { get; private set; } = string.Empty;

    public string? UserAgent { get; private set; }

    public byte[] RowVersion { get; private set; } = [];

    public DateTimeOffset IdleExpiresAt => LastRefreshedAt.AddSeconds(IdleTimeoutSeconds);

    public DateTimeOffset RefreshTokenExpiresAt => IdleExpiresAt < AbsoluteExpiresAt ? IdleExpiresAt : AbsoluteExpiresAt;

    public IReadOnlyList<string> AuthenticationMethodList => AuthenticationMethods.Split(' ', StringSplitOptions.RemoveEmptyEntries);

    public static (Session Session, RefreshToken Token) Start(
        User user,
        byte[] refreshTokenHash,
        IEnumerable<string> authenticationMethods,
        string? userAgent,
        SessionPolicy policy,
        DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(policy);
        if (!user.IsActive)
        {
            throw new DomainException("user_inactive", "Sessions can only be started for active users.");
        }

        var methods = authenticationMethods.Distinct(StringComparer.Ordinal).ToArray();
        if (methods.Length == 0)
        {
            throw new DomainException("invalid_authentication_methods", "At least one authentication method is required.");
        }

        var session = new Session
        {
            Id = Guid.CreateVersion7(now),
            UserId = user.Id,
            CreatedAt = now,
            LastRefreshedAt = now,
            AbsoluteExpiresAt = now + policy.AbsoluteLifetime,
            IdleTimeoutSeconds = (int)policy.IdleTimeout.TotalSeconds,
            SecurityStamp = user.SecurityStamp,
            CurrentGeneration = 1,
            AuthenticationMethods = string.Join(' ', methods),
            UserAgent = Truncate(userAgent),
        };
        return (session, RefreshToken.Create(session.Id, refreshTokenHash, session.CurrentGeneration, now));
    }

    public bool IsActive(DateTimeOffset now) => RevokedAt is null && now < AbsoluteExpiresAt && now < IdleExpiresAt;

    public bool IsValidFor(User user, DateTimeOffset now) =>
        user is not null && user.Id == UserId && user.IsActive && user.SecurityStamp == SecurityStamp && IsActive(now);

    public RefreshResult Refresh(RefreshToken presented, byte[] successorHash, User user, SessionPolicy policy, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(presented);
        ArgumentNullException.ThrowIfNull(policy);
        if (presented.SessionId != Id)
        {
            throw new DomainException("refresh_token_mismatch", "The refresh token does not belong to this session.");
        }

        if (!IsActive(now))
        {
            return new RefreshResult(RefreshOutcome.SessionInactive, null);
        }

        if (user is null || user.Id != UserId || !user.IsActive || user.SecurityStamp != SecurityStamp)
        {
            Revoke(user is { IsActive: false } ? RevocationReasons.UserDisabled : RevocationReasons.SecurityStampChanged, now);
            return new RefreshResult(RefreshOutcome.SessionInactive, null);
        }

        if (presented.Generation == CurrentGeneration && presented.ConsumedAt is null)
        {
            presented.MarkConsumed(now);
            CurrentGeneration++;
            LastRotatedAt = now;
            LastRefreshedAt = now;
            return new RefreshResult(RefreshOutcome.Rotated, RefreshToken.Create(Id, successorHash, CurrentGeneration, now));
        }

        if (presented.Generation == CurrentGeneration - 1 && LastRotatedAt is { } rotatedAt && now - rotatedAt <= policy.RefreshReuseGrace)
        {
            presented.MarkConsumed(now);
            LastRefreshedAt = now;
            return new RefreshResult(RefreshOutcome.ReissuedWithinGrace, RefreshToken.Create(Id, successorHash, CurrentGeneration, now));
        }

        Revoke(RevocationReasons.RefreshTokenReuse, now);
        return new RefreshResult(RefreshOutcome.ReuseDetected, null);
    }

    public bool Revoke(string reason, DateTimeOffset now)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        if (RevokedAt is not null)
        {
            return false;
        }

        RevokedAt = now;
        RevocationReason = reason;
        return true;
    }

    private static string? Truncate(string? userAgent)
    {
        if (string.IsNullOrWhiteSpace(userAgent))
        {
            return null;
        }

        var clean = new string(userAgent.Where(c => !char.IsControl(c)).ToArray()).Trim();
        return clean.Length > UserAgentMaxLength ? clean[..UserAgentMaxLength] : clean;
    }
}
