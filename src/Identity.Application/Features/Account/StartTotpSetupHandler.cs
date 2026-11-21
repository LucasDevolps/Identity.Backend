using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Services;

namespace Identity.Application.Features.Account;

public sealed class StartTotpSetupHandler(IIdentityDbContext db, IPasswordHashing hashing, TotpService totp, AuditTrail audit)
{
    public Task<Result<TotpEnrollmentSecret>> HandleAsync(StartTotpSetupCommand command, CancellationToken cancellationToken) =>
        db.ExecuteInTransactionAsync(
            async token =>
            {
                var user = await db.LockUserAsync(command.UserId, includeRecoveryCodes: false, token);
                if (user is null || !user.IsActive)
                {
                    return Result.Failure<TotpEnrollmentSecret>(ErrorCodes.SessionInvalid);
                }

                if (user.MfaEnabled)
                {
                    return Result.Failure<TotpEnrollmentSecret>(ErrorCodes.MfaAlreadyEnabled);
                }

                if (user.PasswordHash is null || hashing.Verify(user.PasswordHash, command.Password) == PasswordCheck.Failed)
                {
                    audit.Record(SecurityEvents.MfaEnrollment, Outcomes.Failure, user.Id, detail: "invalid-password");
                    await db.SaveChangesAsync(token);
                    return Result.Failure<TotpEnrollmentSecret>(ErrorCodes.InvalidCredentials);
                }

                var secret = totp.BeginEnrollment(user);
                audit.Record(SecurityEvents.MfaEnrollment, Outcomes.Started, user.Id);
                await db.SaveChangesAsync(token);
                return Result.Success(secret);
            },
            cancellationToken);
}
