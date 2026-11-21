using Identity.Application.Abstractions;
using Identity.Application.Security;
using Identity.Application.Services;
using Identity.Domain.Sessions;
using Microsoft.EntityFrameworkCore;

namespace Identity.Application.Features.Authentication;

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
