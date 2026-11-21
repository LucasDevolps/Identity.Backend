using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Services;
using Microsoft.EntityFrameworkCore;

namespace Identity.Application.Features.Administration;

public sealed class BootstrapAdministratorHandler(
    IIdentityDbContext db,
    UserProvisioning provisioning,
    IRequestContext request,
    AuditTrail audit,
    TimeProvider clock)
{
    public Task<Result<BootstrappedAdministrator>> HandleAsync(BootstrapAdministratorCommand command, CancellationToken cancellationToken) =>
        db.ExecuteInTransactionAsync(
            async token =>
            {
                await db.LockAdministratorsAsync(token);
                if (await db.Users.AnyAsync(u => u.IsAdministrator, token))
                {
                    return Result.Failure<BootstrappedAdministrator>(ErrorCodes.AdministratorExists);
                }

                var created = await provisioning.CreateAsync(command.Email, command.DisplayName, isAdministrator: true, clock.GetUtcNow(), token);
                if (!created.Succeeded)
                {
                    return Result.Failure<BootstrappedAdministrator>(created.Error!, created.Details);
                }

                var (user, link, activation) = created.Value;
                audit.Record(SecurityEvents.AdministratorBootstrap, Outcomes.Success, user.Id);
                await db.SaveChangesAsync(token);
                return Result.Success(new BootstrappedAdministrator(user.Id, user.Email, link, activation.ExpiresAt, new EmailRequest(user.Email, EmailTemplate.AccountActivation, request.Culture, link)));
            },
            cancellationToken);
}
