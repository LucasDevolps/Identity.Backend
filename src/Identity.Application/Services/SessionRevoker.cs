using Identity.Application.Abstractions;
using Microsoft.EntityFrameworkCore;

namespace Identity.Application.Services;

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
