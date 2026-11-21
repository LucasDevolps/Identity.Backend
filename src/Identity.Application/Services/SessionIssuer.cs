using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Domain.Sessions;
using Identity.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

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

public sealed record IssuedSession(
    Guid SessionId,
    Guid UserId,
    string AccessToken,
    DateTimeOffset AccessTokenExpiresAt,
    string RefreshToken,
    DateTimeOffset RefreshTokenExpiresAt);

public sealed class SessionIssuer(IIdentityDbContext db, IAccessTokenIssuer tokens, IOptions<SessionLifetimeOptions> options, IRequestContext request)
{
    public IssuedSession Start(User user, IEnumerable<string> authenticationMethods, DateTimeOffset now)
    {
        var (raw, hash) = OpaqueToken.Create();
        var (session, token) = Session.Start(user, hash, authenticationMethods, request.UserAgent, options.Value.ToPolicy(), now);
        db.Sessions.Add(session);
        db.RefreshTokens.Add(token);
        user.MarkSignedIn(now);
        return Describe(user, session, raw, now);
    }

    public IssuedSession Describe(User user, Session session, string rawRefreshToken, DateTimeOffset now)
    {
        var access = tokens.Issue(user, session, now);
        return new IssuedSession(session.Id, user.Id, access.Token, access.ExpiresAt, rawRefreshToken, session.RefreshTokenExpiresAt);
    }
}

public sealed class SessionRevoker(IIdentityDbContext db, AuditTrail audit, TimeProvider clock)
{
    public async Task<int> RevokeAllAsync(Guid userId, string reason, Guid? actorUserId, CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        var revoked = await db.Sessions
            .Where(s => s.UserId == userId && s.RevokedAt == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(s => s.RevokedAt, now).SetProperty(s => s.RevocationReason, reason),
                cancellationToken);
        audit.Record(SecurityEvents.SessionsRevoked, reason, userId, actorUserId: actorUserId, detail: $"count={revoked}");
        return revoked;
    }
}
