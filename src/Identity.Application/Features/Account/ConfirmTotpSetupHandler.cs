using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Services;

namespace Identity.Application.Features.Account;

public sealed class ConfirmTotpSetupHandler(IIdentityDbContext db, TotpService totp, AuditTrail audit, TimeProvider clock)
{
    public Task<Result<IReadOnlyList<string>>> HandleAsync(ConfirmTotpSetupCommand command, CancellationToken cancellationToken) =>
        db.ExecuteInTransactionAsync(
            async token =>
            {
                var user = await db.LockUserAsync(command.UserId, includeRecoveryCodes: true, token);
                if (user is null || !user.IsActive)
                {
                    return Result.Failure<IReadOnlyList<string>>(ErrorCodes.SessionInvalid);
                }

                if (user.MfaEnabled)
                {
                    return Result.Failure<IReadOnlyList<string>>(ErrorCodes.MfaAlreadyEnabled);
                }

                if (user.PendingTotpSecretProtected is null)
                {
                    return Result.Failure<IReadOnlyList<string>>(ErrorCodes.MfaEnrollmentNotStarted);
                }

                var codes = totp.TryCompleteEnrollment(user, command.Code, clock.GetUtcNow());
                audit.Record(SecurityEvents.MfaEnrollment, codes is null ? Outcomes.Failure : Outcomes.Success, user.Id);
                await db.SaveChangesAsync(token);
                return codes is null ? Result.Failure<IReadOnlyList<string>>(ErrorCodes.InvalidCode) : Result.Success<IReadOnlyList<string>>(codes);
            },
            cancellationToken);
}
