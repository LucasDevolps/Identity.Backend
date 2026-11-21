using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Application.Services;
using Identity.Domain.Sessions;
using Identity.Domain.Users;
using Microsoft.EntityFrameworkCore;

namespace Identity.Application.Features.Passwords;

public sealed class ChangePasswordHandler(
    IIdentityDbContext db,
    IPasswordHashing hashing,
    PasswordPolicy policy,
    SessionRevoker revoker,
    IRequestContext request,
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
                    errors.Add(PasswordPolicy.Unchanged);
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
            email.Enqueue(new EmailRequest(address, EmailTemplate.PasswordChanged, request.Culture));
        }

        return result;
    }
}
