using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Services;
using Identity.Domain.Mfa;
using Microsoft.Extensions.Options;

namespace Identity.Application.Features.Authentication;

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
