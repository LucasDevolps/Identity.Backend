using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Application.Services;
using Identity.Domain;
using Identity.Domain.Recovery;
using Identity.Domain.Sessions;
using Identity.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Identity.Application.Features.Administration;

public sealed record CreateUserCommand(string Email, string DisplayName, bool IsAdministrator, Guid ActorUserId);

public sealed record CreatedUser(Guid Id, string Email);

public sealed record SetUserStatusCommand(Guid UserId, Guid ActorUserId);

public sealed record RevokeUserSessionsCommand(Guid UserId, Guid ActorUserId);

public sealed record BootstrapAdministratorCommand(string Email, string DisplayName);

public sealed record BootstrappedAdministrator(Guid UserId, string Email, string ActivationLink, DateTimeOffset ExpiresAt, EmailMessage ActivationMessage);

public sealed class UserProvisioning(IIdentityDbContext db, PasswordLinks links, IOptions<PasswordResetOptions> options)
{
    public async Task<Result<(User User, string Link, PasswordResetToken Token)>> CreateAsync(
        string email,
        string displayName,
        bool isAdministrator,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        if (!EmailAddress.TryCreate(email, out var address))
        {
            return Result.Failure<(User, string, PasswordResetToken)>(ErrorCodes.InvalidRequest, ["email"]);
        }

        if (await db.Users.AnyAsync(u => u.NormalizedEmail == address.Normalized, cancellationToken))
        {
            return Result.Failure<(User, string, PasswordResetToken)>(ErrorCodes.EmailInUse);
        }

        User user;
        try
        {
            user = User.Create(address, displayName, isAdministrator, now);
        }
        catch (DomainException)
        {
            return Result.Failure<(User, string, PasswordResetToken)>(ErrorCodes.InvalidRequest, ["displayName"]);
        }

        var (raw, hash) = OpaqueToken.Create();
        var token = PasswordResetToken.Issue(user, hash, PasswordTokenPurpose.Activation, TimeSpan.FromHours(options.Value.ActivationTokenHours), now);
        db.Users.Add(user);
        db.PasswordResetTokens.Add(token);
        return Result.Success((user, links.Build(PasswordTokenPurpose.Activation, raw), token));
    }
}

public sealed class CreateUserHandler(
    IIdentityDbContext db,
    UserProvisioning provisioning,
    PasswordLinks links,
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

        email.Enqueue(links.ActivationEmail(user.Email, link));
        return Result.Success(new CreatedUser(user.Id, user.Email));
    }
}

public sealed class DisableUserHandler(IIdentityDbContext db, SessionRevoker revoker, AuditTrail audit, TimeProvider clock)
{
    public async Task<Result> HandleAsync(SetUserStatusCommand command, CancellationToken cancellationToken)
    {
        if (command.UserId == command.ActorUserId)
        {
            return Result.Failure(ErrorCodes.CannotTargetSelf);
        }

        return await db.ExecuteInTransactionAsync(
            async token =>
            {
                await db.LockAdministratorsAsync(token);
                var user = await db.LockUserAsync(command.UserId, includeRecoveryCodes: false, token);
                if (user is null)
                {
                    return Result.Failure(ErrorCodes.NotFound);
                }

                if (user.IsAdministrator && user.IsActive &&
                    await db.Users.CountAsync(u => u.IsAdministrator && u.Status == UserStatus.Active, token) <= 1)
                {
                    return Result.Failure(ErrorCodes.LastAdministrator);
                }

                user.Disable(clock.GetUtcNow());
                await revoker.RevokeAllAsync(user.Id, RevocationReasons.UserDisabled, command.ActorUserId, token);
                audit.Record(SecurityEvents.UserDisabled, Outcomes.Success, user.Id, actorUserId: command.ActorUserId);
                await db.SaveChangesAsync(token);
                return Result.Success();
            },
            cancellationToken);
    }
}

public sealed class EnableUserHandler(IIdentityDbContext db, AuditTrail audit)
{
    public Task<Result> HandleAsync(SetUserStatusCommand command, CancellationToken cancellationToken) =>
        db.ExecuteInTransactionAsync(
            async token =>
            {
                var user = await db.LockUserAsync(command.UserId, includeRecoveryCodes: false, token);
                if (user is null)
                {
                    return Result.Failure(ErrorCodes.NotFound);
                }

                user.Enable();
                audit.Record(SecurityEvents.UserEnabled, Outcomes.Success, user.Id, actorUserId: command.ActorUserId);
                await db.SaveChangesAsync(token);
                return Result.Success();
            },
            cancellationToken);
}

public sealed class RevokeUserSessionsHandler(IIdentityDbContext db, SessionRevoker revoker)
{
    public Task<Result> HandleAsync(RevokeUserSessionsCommand command, CancellationToken cancellationToken) =>
        db.ExecuteInTransactionAsync(
            async token =>
            {
                var user = await db.LockUserAsync(command.UserId, includeRecoveryCodes: false, token);
                if (user is null)
                {
                    return Result.Failure(ErrorCodes.NotFound);
                }

                user.RevokeAllSessions();
                await revoker.RevokeAllAsync(user.Id, RevocationReasons.AdministratorRevoked, command.ActorUserId, token);
                await db.SaveChangesAsync(token);
                return Result.Success();
            },
            cancellationToken);
}

public sealed class BootstrapAdministratorHandler(
    IIdentityDbContext db,
    UserProvisioning provisioning,
    PasswordLinks links,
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
                return Result.Success(new BootstrappedAdministrator(user.Id, user.Email, link, activation.ExpiresAt, links.ActivationEmail(user.Email, link)));
            },
            cancellationToken);
}
