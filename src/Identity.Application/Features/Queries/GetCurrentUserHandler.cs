using Identity.Application.Abstractions;
using Identity.Domain.Users;
using Microsoft.EntityFrameworkCore;

namespace Identity.Application.Features.Queries;

public sealed class GetCurrentUserHandler(IIdentityDbContext db)
{
    public Task<CurrentUserView?> HandleAsync(Guid userId, CancellationToken cancellationToken) =>
        db.Users.AsNoTracking()
            .Where(u => u.Id == userId && u.Status == UserStatus.Active)
            .Select(u => new CurrentUserView(
                u.Id,
                u.Email,
                u.DisplayName,
                u.IsAdministrator,
                u.MfaEnabledAt != null && u.TotpSecretProtected != null,
                u.RecoveryCodes.Count(c => c.UsedAt == null)))
            .SingleOrDefaultAsync(cancellationToken);
}
