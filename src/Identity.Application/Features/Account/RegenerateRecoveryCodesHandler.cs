using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Application.Services;

namespace Identity.Application.Features.Account;

public sealed class RegenerateRecoveryCodesHandler(IIdentityDbContext db, TotpService totp, AuditTrail audit, TimeProvider clock)
{
    public Task<Result<IReadOnlyList<string>>> HandleAsync(RegenerateRecoveryCodesCommand command, CancellationToken cancellationToken) =>
        db.ExecuteInTransactionAsync(
            async token =>
            {
                var now = clock.GetUtcNow();
                var user = await db.LockUserAsync(command.UserId, includeRecoveryCodes: true, token);
                if (user is null || !user.IsActive)
                {
                    return Result.Failure<IReadOnlyList<string>>(ErrorCodes.SessionInvalid);
                }

                if (!totp.VerifyCode(user, command.Code, now))
                {
                    audit.Record(SecurityEvents.MfaRecoveryCodes, Outcomes.Failure, user.Id);
                    await db.SaveChangesAsync(token);
                    return Result.Failure<IReadOnlyList<string>>(ErrorCodes.InvalidCode);
                }

                var (plain, codes) = RecoveryCodes.Generate(user.Id, now);
                user.ReplaceRecoveryCodes(codes);
                audit.Record(SecurityEvents.MfaRecoveryCodes, Outcomes.Success, user.Id);
                await db.SaveChangesAsync(token);
                return Result.Success(plain);
            },
            cancellationToken);
}
