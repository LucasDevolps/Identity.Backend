using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Application.Services;
using Identity.Domain.Recovery;
using Identity.Domain.Sessions;
using Identity.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Identity.Application.Features.Passwords;

public sealed record ChangePasswordCommand(Guid UserId, string CurrentPassword, string NewPassword);

public sealed record ForgotPasswordCommand(string Email);

public sealed record ResetPasswordCommand(string Token, string NewPassword);

public sealed class ChangePasswordHandler(
    IIdentityDbContext db,
    IPasswordHashing hashing,
    PasswordPolicy policy,
    SessionRevoker revoker,
    PasswordLinks links,
    IEmailDispatcher email,
    AuditTrail audit,
    TimeProvider clock)
{
    public async Task<Result> HandleAsync(ChangePasswordCommand command, CancellationToken cancellationToken)
    {
        var result = await db.ExecuteInTransactionAsync(
            async token =>
            {
                var user = await db.LockUserAsync(command.UserId, includeRecoveryCodes: false, token);
                if (user is null || !user.IsActive)
                {
                    return Result.Failure(ErrorCodes.SessionInvalid);
                }

                if (user.PasswordHash is null || hashing.Verify(user.PasswordHash, command.CurrentPassword) == PasswordCheck.Failed)
                {
                    audit.Record(SecurityEvents.PasswordChanged, Outcomes.Failure, user.Id, detail: "invalid-current-password");
                    await db.SaveChangesAsync(token);
                    return Result.Failure(ErrorCodes.InvalidCredentials);
                }

                var errors = policy.Validate(command.NewPassword, EmailAddress.Create(user.Email)).ToList();
                if (string.Equals(command.NewPassword, command.CurrentPassword, StringComparison.Ordinal))
                {
                    errors.Add("password_unchanged");
                }

                if (errors.Count > 0)
                {
                    return Result.Failure(ErrorCodes.PasswordPolicy, errors);
                }

                user.SetPassword(hashing.Hash(command.NewPassword), clock.GetUtcNow());
                await revoker.RevokeAllAsync(user.Id, RevocationReasons.PasswordChanged, null, token);
                audit.Record(SecurityEvents.PasswordChanged, Outcomes.Success, user.Id);
                await db.SaveChangesAsync(token);
                return Result.Success();
            },
            cancellationToken);

        if (result.Succeeded)
        {
            var address = await db.Users.AsNoTracking().Where(u => u.Id == command.UserId).Select(u => u.Email).SingleAsync(cancellationToken);
            email.Enqueue(links.PasswordChangedEmail(address));
        }

        return result;
    }
}

public sealed class ForgotPasswordHandler(
    IIdentityDbContext db,
    PasswordLinks links,
    IEmailDispatcher email,
    AuditTrail audit,
    IOptions<PasswordResetOptions> options,
    TimeProvider clock)
{
    public async Task HandleAsync(ForgotPasswordCommand command, CancellationToken cancellationToken)
    {
        var user = EmailAddress.TryCreate(command.Email, out var address)
            ? await db.Users.SingleOrDefaultAsync(u => u.NormalizedEmail == address.Normalized, cancellationToken)
            : null;
        if (user is null || !user.IsActive)
        {
            audit.Record(SecurityEvents.PasswordForgot, Outcomes.Ignored, user?.Id, detail: user is null ? "unknown-account" : "inactive");
            await db.SaveChangesAsync(cancellationToken);
            return;
        }

        var now = clock.GetUtcNow();
        await db.PasswordResetTokens
            .Where(t => t.UserId == user.Id && t.ConsumedAt == null && t.Purpose == PasswordTokenPurpose.Reset)
            .ExecuteDeleteAsync(cancellationToken);
        var (raw, hash) = OpaqueToken.Create();
        db.PasswordResetTokens.Add(PasswordResetToken.Issue(user, hash, PasswordTokenPurpose.Reset, TimeSpan.FromMinutes(options.Value.TokenMinutes), now));
        audit.Record(SecurityEvents.PasswordForgot, Outcomes.Issued, user.Id);
        await db.SaveChangesAsync(cancellationToken);
        email.Enqueue(links.ResetEmail(user.Email, links.Build(PasswordTokenPurpose.Reset, raw)));
    }
}

public sealed class ResetPasswordHandler(
    IIdentityDbContext db,
    IPasswordHashing hashing,
    PasswordPolicy policy,
    SessionRevoker revoker,
    PasswordLinks links,
    IEmailDispatcher email,
    AuditTrail audit,
    TimeProvider clock)
{
    public async Task<Result> HandleAsync(ResetPasswordCommand command, CancellationToken cancellationToken)
    {
        if (!OpaqueToken.TryHash(command.Token, out var hash))
        {
            return Result.Failure(ErrorCodes.InvalidToken);
        }

        var located = await db.PasswordResetTokens.AsNoTracking()
            .Where(t => t.TokenHash == hash)
            .Select(t => new { t.Id, t.UserId })
            .SingleOrDefaultAsync(cancellationToken);
        if (located is null)
        {
            audit.Record(SecurityEvents.PasswordReset, Outcomes.Failure, detail: "unknown-token");
            await db.SaveChangesAsync(cancellationToken);
            return Result.Failure(ErrorCodes.InvalidToken);
        }

        string? notify = null;
        var result = await db.ExecuteInTransactionAsync(
            async token =>
            {
                var now = clock.GetUtcNow();
                var user = await db.LockUserAsync(located.UserId, includeRecoveryCodes: false, token);
                var resetToken = await db.PasswordResetTokens.SingleAsync(t => t.Id == located.Id, token);
                if (user is null || !resetToken.IsUsableFor(user, now))
                {
                    audit.Record(SecurityEvents.PasswordReset, Outcomes.Failure, located.UserId, detail: "unusable-token");
                    await db.SaveChangesAsync(token);
                    return Result.Failure(ErrorCodes.InvalidToken);
                }

                var errors = policy.Validate(command.NewPassword, EmailAddress.Create(user.Email));
                if (errors.Count > 0)
                {
                    return Result.Failure(ErrorCodes.PasswordPolicy, errors);
                }

                resetToken.Consume(now);
                user.SetPassword(hashing.Hash(command.NewPassword), now);
                await revoker.RevokeAllAsync(user.Id, RevocationReasons.PasswordReset, null, token);
                audit.Record(SecurityEvents.PasswordReset, Outcomes.Success, user.Id, detail: resetToken.Purpose.ToString());
                await db.SaveChangesAsync(token);
                notify = user.Email;
                return Result.Success();
            },
            cancellationToken);

        if (notify is not null)
        {
            email.Enqueue(links.PasswordChangedEmail(notify));
        }

        return result;
    }
}
