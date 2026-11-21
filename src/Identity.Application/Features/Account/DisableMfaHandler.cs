using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Services;
using Identity.Domain.Sessions;
using Microsoft.Extensions.Options;

namespace Identity.Application.Features.Account;

public sealed class DisableMfaHandler(
    IIdentityDbContext db,
    IPasswordHashing hashing,
    TotpService totp,
    SessionRevoker revoker,
    AuditTrail audit,
    IOptions<MfaOptions> options,
    TimeProvider clock)
{
    public Task<Result> HandleAsync(DisableMfaCommand command, CancellationToken cancellationToken) =>
        db.ExecuteInTransactionAsync(
            async token =>
            {
                var user = await db.LockUserAsync(command.UserId, includeRecoveryCodes: true, token);
                if (user is null || !user.IsActive)
                {
                    return Result.Failure(ErrorCodes.SessionInvalid);
                }

                if (!user.MfaEnabled)
                {
                    return Result.Failure(ErrorCodes.MfaNotEnabled);
                }

                if (user.IsAdministrator && options.Value.RequiredForAdministrators)
                {
                    return Result.Failure(ErrorCodes.MfaRequiredForAdministrators);
                }

                var passwordOk = user.PasswordHash is not null && hashing.Verify(user.PasswordHash, command.Password) != PasswordCheck.Failed;
                if (!passwordOk || !totp.VerifyCode(user, command.Code, clock.GetUtcNow()))
                {
                    audit.Record(SecurityEvents.MfaDisabled, Outcomes.Failure, user.Id);
                    await db.SaveChangesAsync(token);
                    return Result.Failure(ErrorCodes.InvalidCredentials);
                }

                user.DisableMfa();
                await revoker.RevokeAllAsync(user.Id, RevocationReasons.MfaDisabled, null, token);
                audit.Record(SecurityEvents.MfaDisabled, Outcomes.Success, user.Id);
                await db.SaveChangesAsync(token);
                return Result.Success();
            },
            cancellationToken);
}
