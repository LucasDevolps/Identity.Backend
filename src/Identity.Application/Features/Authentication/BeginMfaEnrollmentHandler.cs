using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Services;
using Identity.Domain.Mfa;
using Microsoft.Extensions.Options;

namespace Identity.Application.Features.Authentication;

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
