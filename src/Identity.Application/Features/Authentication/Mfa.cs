using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Services;
using Identity.Domain.Mfa;
using Microsoft.Extensions.Options;

namespace Identity.Application.Features.Authentication;

public sealed record VerifyMfaCommand(string ChallengeToken, string? Code, string? RecoveryCode);

public sealed record BeginMfaEnrollmentCommand(string ChallengeToken);

public sealed record CompleteMfaEnrollmentCommand(string ChallengeToken, string Code);

public sealed record CompletedEnrollment(IssuedSession Session, IReadOnlyList<string> RecoveryCodes);

public sealed class VerifyMfaHandler(
    IIdentityDbContext db,
    MfaChallengeService challenges,
    TotpService totp,
    SessionIssuer sessions,
    AuditTrail audit,
    IOptions<MfaOptions> options,
    TimeProvider clock)
{
    public Task<Result<IssuedSession>> HandleAsync(VerifyMfaCommand command, CancellationToken cancellationToken) =>
        db.ExecuteInTransactionAsync(
            async token =>
            {
                var now = clock.GetUtcNow();
                var context = await challenges.LockAsync(command.ChallengeToken, token);
                if (context is null || !context.Challenge.IsUsableFor(context.User, MfaChallengeKind.Verify, options.Value.MaxAttempts, now))
                {
                    audit.Record(SecurityEvents.LoginMfa, Outcomes.Failure, context?.User.Id, detail: "invalid-challenge");
                    await db.SaveChangesAsync(token);
                    return Result.Failure<IssuedSession>(ErrorCodes.InvalidCode);
                }

                var user = context.User;
                var usingRecoveryCode = string.IsNullOrWhiteSpace(command.Code);
                var verified = usingRecoveryCode
                    ? TotpService.RedeemRecoveryCode(user, command.RecoveryCode, now)
                    : totp.VerifyCode(user, command.Code, now);
                if (!verified)
                {
                    context.Challenge.RegisterFailedAttempt();
                    audit.Record(SecurityEvents.LoginMfa, Outcomes.Failure, user.Id, detail: usingRecoveryCode ? "invalid-recovery-code" : "invalid-code");
                    await db.SaveChangesAsync(token);
                    return Result.Failure<IssuedSession>(ErrorCodes.InvalidCode);
                }

                context.Challenge.Consume(now);
                var session = sessions.Start(
                    user,
                    usingRecoveryCode ? AuthenticationMethods.PasswordAndRecoveryCode : AuthenticationMethods.PasswordAndTotp,
                    now);
                audit.Record(SecurityEvents.LoginMfa, Outcomes.Success, user.Id, session.SessionId, detail: usingRecoveryCode ? "recovery-code" : "totp");
                await db.SaveChangesAsync(token);
                return Result.Success(session);
            },
            cancellationToken);
}

public sealed class BeginMfaEnrollmentHandler(
    IIdentityDbContext db,
    MfaChallengeService challenges,
    TotpService totp,
    AuditTrail audit,
    IOptions<MfaOptions> options,
    TimeProvider clock)
{
    public Task<Result<TotpEnrollmentSecret>> HandleAsync(BeginMfaEnrollmentCommand command, CancellationToken cancellationToken) =>
        db.ExecuteInTransactionAsync(
            async token =>
            {
                var now = clock.GetUtcNow();
                var context = await challenges.LockAsync(command.ChallengeToken, token);
                if (context is null || context.User.MfaEnabled ||
                    !context.Challenge.IsUsableFor(context.User, MfaChallengeKind.Enroll, options.Value.MaxAttempts, now))
                {
                    return Result.Failure<TotpEnrollmentSecret>(ErrorCodes.InvalidToken);
                }

                var secret = totp.BeginEnrollment(context.User);
                audit.Record(SecurityEvents.MfaEnrollment, Outcomes.Started, context.User.Id);
                await db.SaveChangesAsync(token);
                return Result.Success(secret);
            },
            cancellationToken);
}

public sealed class CompleteMfaEnrollmentHandler(
    IIdentityDbContext db,
    MfaChallengeService challenges,
    TotpService totp,
    SessionIssuer sessions,
    AuditTrail audit,
    IOptions<MfaOptions> options,
    TimeProvider clock)
{
    public Task<Result<CompletedEnrollment>> HandleAsync(CompleteMfaEnrollmentCommand command, CancellationToken cancellationToken) =>
        db.ExecuteInTransactionAsync(
            async token =>
            {
                var now = clock.GetUtcNow();
                var context = await challenges.LockAsync(command.ChallengeToken, token);
                if (context is null || !context.Challenge.IsUsableFor(context.User, MfaChallengeKind.Enroll, options.Value.MaxAttempts, now))
                {
                    return Result.Failure<CompletedEnrollment>(ErrorCodes.InvalidCode);
                }

                var codes = totp.TryCompleteEnrollment(context.User, command.Code, now);
                if (codes is null)
                {
                    context.Challenge.RegisterFailedAttempt();
                    audit.Record(SecurityEvents.MfaEnrollment, Outcomes.Failure, context.User.Id);
                    await db.SaveChangesAsync(token);
                    return Result.Failure<CompletedEnrollment>(ErrorCodes.InvalidCode);
                }

                context.Challenge.Consume(now);
                var session = sessions.Start(context.User, AuthenticationMethods.PasswordAndTotp, now);
                audit.Record(SecurityEvents.MfaEnrollment, Outcomes.Success, context.User.Id, session.SessionId);
                audit.Record(SecurityEvents.LoginMfa, Outcomes.Success, context.User.Id, session.SessionId, detail: "enrollment");
                await db.SaveChangesAsync(token);
                return Result.Success(new CompletedEnrollment(session, codes));
            },
            cancellationToken);
}
