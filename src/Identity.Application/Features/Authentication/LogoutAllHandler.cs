using Identity.Application.Abstractions;
using Identity.Application.Services;
using Identity.Domain.Sessions;

namespace Identity.Application.Features.Authentication;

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
