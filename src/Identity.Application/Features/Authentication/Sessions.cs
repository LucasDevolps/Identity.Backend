using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Application.Services;
using Identity.Domain.Sessions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Identity.Application.Features.Authentication;

public sealed record RefreshSessionCommand(string? RefreshToken);

public sealed record LogoutCommand(string? RefreshToken, Guid? SessionId, Guid? UserId);

public sealed record LogoutAllCommand(Guid UserId);

public sealed class RefreshSessionHandler(
    IIdentityDbContext db,
    SessionIssuer sessions,
    AuditTrail audit,
    IOptions<SessionLifetimeOptions> options,
    TimeProvider clock)
{
    public async Task<Result<IssuedSession>> HandleAsync(RefreshSessionCommand command, CancellationToken cancellationToken)
    {
        if (!OpaqueToken.TryHash(command.RefreshToken, out var hash))
        {
            return Result.Failure<IssuedSession>(ErrorCodes.InvalidToken);
        }

        var located = await db.RefreshTokens.AsNoTracking()
            .Where(t => t.TokenHash == hash)
            .Select(t => new { t.Id, t.SessionId })
            .SingleOrDefaultAsync(cancellationToken);
        if (located is null)
        {
            audit.Record(SecurityEvents.Refresh, Outcomes.Rejected, detail: "unknown-token");
            await db.SaveChangesAsync(cancellationToken);
            return Result.Failure<IssuedSession>(ErrorCodes.InvalidToken);
        }

        return await db.ExecuteInTransactionAsync(
            async token =>
            {
                var now = clock.GetUtcNow();
                var session = await db.LockSessionAsync(located.SessionId, token);
                if (session is null)
                {
                    return Result.Failure<IssuedSession>(ErrorCodes.InvalidToken);
                }

                var presented = await db.RefreshTokens.SingleAsync(t => t.Id == located.Id, token);
                var user = await db.Users.SingleAsync(u => u.Id == session.UserId, token);
                var (raw, successorHash) = OpaqueToken.Create();
                var result = session.Refresh(presented, successorHash, user, options.Value.ToPolicy(), now);
                if (!result.Succeeded)
                {
                    var outcome = result.Outcome == RefreshOutcome.ReuseDetected ? Outcomes.ReuseDetected : Outcomes.Rejected;
                    audit.Record(SecurityEvents.Refresh, outcome, session.UserId, session.Id, detail: session.RevocationReason);
                    await db.SaveChangesAsync(token);
                    return Result.Failure<IssuedSession>(ErrorCodes.InvalidToken);
                }

                db.RefreshTokens.Add(result.Token!);
                var issued = sessions.Describe(user, session, raw, now);
                var rotated = result.Outcome == RefreshOutcome.Rotated ? Outcomes.Rotated : Outcomes.ReissuedWithinGrace;
                audit.Record(SecurityEvents.Refresh, rotated, user.Id, session.Id);
                await db.SaveChangesAsync(token);
                return Result.Success(issued);
            },
            cancellationToken);
    }
}

public sealed class LogoutHandler(IIdentityDbContext db, AuditTrail audit, TimeProvider clock)
{
    public async Task HandleAsync(LogoutCommand command, CancellationToken cancellationToken)
    {
        Guid? sessionId = null;
        if (OpaqueToken.TryHash(command.RefreshToken, out var hash))
        {
            sessionId = await db.RefreshTokens.AsNoTracking()
                .Where(t => t.TokenHash == hash)
                .Select(t => (Guid?)t.SessionId)
                .SingleOrDefaultAsync(cancellationToken);
        }

        if (sessionId is null && command.SessionId is { } fromToken && command.UserId is { } owner)
        {
            sessionId = await db.Sessions.AsNoTracking()
                .Where(s => s.Id == fromToken && s.UserId == owner)
                .Select(s => (Guid?)s.Id)
                .SingleOrDefaultAsync(cancellationToken);
        }

        if (sessionId is null)
        {
            return;
        }

        await db.ExecuteInTransactionAsync(
            async token =>
            {
                var session = await db.LockSessionAsync(sessionId.Value, token);
                if (session is not null && session.Revoke(RevocationReasons.Logout, clock.GetUtcNow()))
                {
                    audit.Record(SecurityEvents.Logout, Outcomes.Success, session.UserId, session.Id);
                    await db.SaveChangesAsync(token);
                }

                return true;
            },
            cancellationToken);
    }
}

public sealed class LogoutAllHandler(IIdentityDbContext db, SessionRevoker revoker, AuditTrail audit)
{
    public Task HandleAsync(LogoutAllCommand command, CancellationToken cancellationToken) =>
        db.ExecuteInTransactionAsync(
            async token =>
            {
                var user = await db.LockUserAsync(command.UserId, includeRecoveryCodes: false, token);
                if (user is null)
                {
                    return false;
                }

                user.RevokeAllSessions();
                await revoker.RevokeAllAsync(user.Id, RevocationReasons.LogoutAll, null, token);
                audit.Record(SecurityEvents.LogoutAll, Outcomes.Success, user.Id);
                await db.SaveChangesAsync(token);
                return true;
            },
            cancellationToken);
}
