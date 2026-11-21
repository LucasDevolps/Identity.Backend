using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Application.Services;
using Identity.Domain.Sessions;
using Identity.Domain.Users;
using Microsoft.EntityFrameworkCore;

namespace Identity.Application.Features.Passwords;

public sealed class ResetPasswordHandler(
    IIdentityDbContext db,
    IPasswordHashing hashing,
    PasswordPolicy policy,
    SessionRevoker revoker,
    IRequestContext request,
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
            email.Enqueue(new EmailRequest(notify, EmailTemplate.PasswordChanged, request.Culture));
        }

        return result;
    }
}
