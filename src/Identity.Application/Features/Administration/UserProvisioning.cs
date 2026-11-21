using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Application.Services;
using Identity.Domain;
using Identity.Domain.Recovery;
using Identity.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Identity.Application.Features.Administration;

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
