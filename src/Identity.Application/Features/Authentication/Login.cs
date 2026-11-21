using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Services;
using Identity.Domain.Mfa;
using Identity.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Identity.Application.Features.Authentication;

public sealed record LoginCommand(string Email, string Password);

public abstract record LoginOutcome
{
    public sealed record Authenticated(IssuedSession Session) : LoginOutcome;

    public sealed record MfaRequired(IssuedChallenge Challenge) : LoginOutcome;

    public sealed record MfaEnrollmentRequired(IssuedChallenge Challenge) : LoginOutcome;

    public sealed record Rejected : LoginOutcome;
}

public sealed class LoginHandler(
    IIdentityDbContext db,
    IPasswordHashing hashing,
    SessionIssuer sessions,
    MfaChallengeService challenges,
    AuditTrail audit,
    IOptions<LockoutOptions> lockout,
    IOptions<MfaOptions> mfa,
    TimeProvider clock)
{
    public async Task<LoginOutcome> HandleAsync(LoginCommand command, CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        var user = EmailAddress.TryCreate(command.Email, out var email)
            ? await db.Users.SingleOrDefaultAsync(u => u.NormalizedEmail == email.Normalized, cancellationToken)
            : null;

        if (user?.PasswordHash is null)
        {
            hashing.VerifyAgainstDummy(command.Password);
            return await RejectAsync(user?.Id, user is null ? "unknown-account" : "no-password", cancellationToken);
        }

        var check = hashing.Verify(user.PasswordHash, command.Password);
        if (user.IsLockedOut(now))
        {
            audit.Record(SecurityEvents.Login, Outcomes.Blocked, user.Id, detail: "locked-out");
            await db.SaveChangesAsync(cancellationToken);
            return new LoginOutcome.Rejected();
        }

        if (check == PasswordCheck.Failed)
        {
            await RegisterFailureAsync(user.Id, now, cancellationToken);
            return new LoginOutcome.Rejected();
        }

        if (!user.IsActive)
        {
            return await RejectAsync(user.Id, "inactive", cancellationToken);
        }

        user.ResetFailedLogins();
        if (check == PasswordCheck.SuccessRehashNeeded)
        {
            user.UpgradePasswordHash(hashing.Hash(command.Password));
        }

        LoginOutcome outcome;
        if (user.MfaEnabled)
        {
            outcome = new LoginOutcome.MfaRequired(challenges.Issue(user, MfaChallengeKind.Verify, now));
            audit.Record(SecurityEvents.Login, Outcomes.MfaRequired, user.Id);
        }
        else if (user.IsAdministrator && mfa.Value.RequiredForAdministrators)
        {
            outcome = new LoginOutcome.MfaEnrollmentRequired(challenges.Issue(user, MfaChallengeKind.Enroll, now));
            audit.Record(SecurityEvents.Login, Outcomes.MfaEnrollmentRequired, user.Id);
        }
        else
        {
            var session = sessions.Start(user, AuthenticationMethods.PasswordOnly, now);
            outcome = new LoginOutcome.Authenticated(session);
            audit.Record(SecurityEvents.Login, Outcomes.Success, user.Id, session.SessionId);
        }

        try
        {
            await db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateConcurrencyException)
        {
            db.DiscardChanges();
            return await RejectAsync(user.Id, "concurrent-change", cancellationToken);
        }

        return outcome;
    }

    private async Task<LoginOutcome> RejectAsync(Guid? userId, string detail, CancellationToken cancellationToken)
    {
        audit.Record(SecurityEvents.Login, Outcomes.Failure, userId, detail: detail);
        await db.SaveChangesAsync(cancellationToken);
        return new LoginOutcome.Rejected();
    }

    private Task<bool> RegisterFailureAsync(Guid userId, DateTimeOffset now, CancellationToken cancellationToken) =>
        db.ExecuteInTransactionAsync(
            async token =>
            {
                var locked = await db.LockUserAsync(userId, includeRecoveryCodes: false, token);
                var becameLocked = locked is not null && locked.RecordFailedLogin(lockout.Value.ToPolicy(), now);
                audit.Record(SecurityEvents.Login, Outcomes.Failure, userId, detail: "invalid-password");
                if (becameLocked)
                {
                    audit.Record(SecurityEvents.Lockout, Outcomes.Locked, userId);
                }

                await db.SaveChangesAsync(token);
                return becameLocked;
            },
            cancellationToken);
}
