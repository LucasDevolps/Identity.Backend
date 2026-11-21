using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Services;
using Microsoft.EntityFrameworkCore;

namespace Identity.Application.Features.Administration;

public sealed class CreateUserHandler(
    IIdentityDbContext db,
    UserProvisioning provisioning,
    IRequestContext request,
    IEmailDispatcher email,
    AuditTrail audit,
    TimeProvider clock)
{
    public async Task<Result<CreatedUser>> HandleAsync(CreateUserCommand command, CancellationToken cancellationToken)
    {
        var created = await provisioning.CreateAsync(command.Email, command.DisplayName, command.IsAdministrator, clock.GetUtcNow(), cancellationToken);
        if (!created.Succeeded)
        {
            return Result.Failure<CreatedUser>(created.Error!, created.Details);
        }

        var (user, link, _) = created.Value;
        audit.Record(SecurityEvents.UserCreated, Outcomes.Success, user.Id, actorUserId: command.ActorUserId, detail: user.IsAdministrator ? "administrator" : "user");
        try
        {
            await db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            db.DiscardChanges();
            return Result.Failure<CreatedUser>(ErrorCodes.EmailInUse);
        }

        email.Enqueue(new EmailRequest(user.Email, EmailTemplate.AccountActivation, request.Culture, link));
        return Result.Success(new CreatedUser(user.Id, user.Email));
    }
}
