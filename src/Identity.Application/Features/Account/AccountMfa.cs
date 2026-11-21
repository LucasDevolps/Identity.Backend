using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Application.Services;
using Identity.Domain.Sessions;
using Microsoft.Extensions.Options;

namespace Identity.Application.Features.Account;

public sealed record StartTotpSetupCommand(Guid UserId, string Password);

public sealed record ConfirmTotpSetupCommand(Guid UserId, string Code);

public sealed record DisableMfaCommand(Guid UserId, string Password, string Code);

public sealed record RegenerateRecoveryCodesCommand(Guid UserId, string Code);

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
