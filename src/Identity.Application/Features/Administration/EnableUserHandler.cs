using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Services;

namespace Identity.Application.Features.Administration;

public sealed class EnableUserHandler(IIdentityDbContext db, AuditTrail audit)
{
    public Task<Result> HandleAsync(SetUserStatusCommand command, CancellationToken cancellationToken) =>
        db.ExecuteInTransactionAsync(
            async token =>
            {
                var user = await db.LockUserAsync(command.UserId, includeRecoveryCodes: false, token);
                if (user is null)
                {
                    return Result.Failure(ErrorCodes.NotFound);
                }

                user.Enable();
                audit.Record(SecurityEvents.UserEnabled, Outcomes.Success, user.Id, actorUserId: command.ActorUserId);
                await db.SaveChangesAsync(token);
                return Result.Success();
            },
            cancellationToken);
}
