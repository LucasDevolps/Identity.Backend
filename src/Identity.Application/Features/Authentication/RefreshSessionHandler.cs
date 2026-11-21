using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Application.Services;
using Identity.Domain.Sessions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Identity.Application.Features.Authentication;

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
