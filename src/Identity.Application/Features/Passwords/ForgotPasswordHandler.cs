using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Application.Services;
using Identity.Domain.Recovery;
using Identity.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Identity.Application.Features.Passwords;

public sealed class ForgotPasswordHandler(
    IIdentityDbContext db,
    PasswordLinks links,
    IEmailDispatcher email,
    IRequestContext request,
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
        email.Enqueue(new EmailRequest(user.Email, EmailTemplate.PasswordReset, request.Culture, links.Build(PasswordTokenPurpose.Reset, raw)));
    }
}
