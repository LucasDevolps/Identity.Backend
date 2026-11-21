using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Services;
using Identity.Domain.Sessions;
using Identity.Domain.Users;
using Microsoft.EntityFrameworkCore;

namespace Identity.Application.Features.Administration;

public sealed class DisableUserHandler(IIdentityDbContext db, SessionRevoker revoker, AuditTrail audit, TimeProvider clock)
{
    public async Task<Result> HandleAsync(SetUserStatusCommand command, CancellationToken cancellationToken)
    {
        if (command.UserId == command.ActorUserId)
        {
            return Result.Failure(ErrorCodes.CannotTargetSelf);
        }

        return await db.ExecuteInTransactionAsync(
            async token =>
            {
                await db.LockAdministratorsAsync(token);
                var user = await db.LockUserAsync(command.UserId, includeRecoveryCodes: false, token);
                if (user is null)
                {
                    return Result.Failure(ErrorCodes.NotFound);
                }

                if (user.IsAdministrator && user.IsActive &&
                    await db.Users.CountAsync(u => u.IsAdministrator && u.Status == UserStatus.Active, token) <= 1)
                {
                    return Result.Failure(ErrorCodes.LastAdministrator);
                }

                user.Disable(clock.GetUtcNow());
                await revoker.RevokeAllAsync(user.Id, RevocationReasons.UserDisabled, command.ActorUserId, token);
                audit.Record(SecurityEvents.UserDisabled, Outcomes.Success, user.Id, actorUserId: command.ActorUserId);
                await db.SaveChangesAsync(token);
                return Result.Success();
            },
            cancellationToken);
    }
}
