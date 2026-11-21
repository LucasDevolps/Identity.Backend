using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Services;
using Identity.Domain.Sessions;

namespace Identity.Application.Features.Administration;

public sealed class RevokeUserSessionsHandler(IIdentityDbContext db, SessionRevoker revoker)
{
    public Task<Result> HandleAsync(RevokeUserSessionsCommand command, CancellationToken cancellationToken) =>
        db.ExecuteInTransactionAsync(
            async token =>
            {
                var user = await db.LockUserAsync(command.UserId, includeRecoveryCodes: false, token);
                if (user is null)
                {
                    return Result.Failure(ErrorCodes.NotFound);
                }

                user.RevokeAllSessions();
                await revoker.RevokeAllAsync(user.Id, RevocationReasons.AdministratorRevoked, command.ActorUserId, token);
                await db.SaveChangesAsync(token);
                return Result.Success();
            },
            cancellationToken);
}
