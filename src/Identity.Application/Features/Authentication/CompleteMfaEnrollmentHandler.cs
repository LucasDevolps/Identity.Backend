using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Services;
using Identity.Domain.Mfa;
using Microsoft.Extensions.Options;

namespace Identity.Application.Features.Authentication;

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
