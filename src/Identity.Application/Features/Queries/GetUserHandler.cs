using Identity.Application.Abstractions;
using Microsoft.EntityFrameworkCore;

namespace Identity.Application.Features.Queries;

public sealed class GetUserHandler(IIdentityDbContext db, TimeProvider clock)
{
    public async Task<UserDetailsView?> HandleAsync(Guid userId, CancellationToken cancellationToken)
    {
        var user = await db.Users.AsNoTracking().SingleOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null)
        {
            return null;
        }

        var now = clock.GetUtcNow();
        var sessions = await db.Sessions.AsNoTracking()
            .Where(s => s.UserId == userId && s.RevokedAt == null && s.AbsoluteExpiresAt > now)
            .OrderByDescending(s => s.LastRefreshedAt)
            .Take(50)
            .ToListAsync(cancellationToken);
        var active = sessions
            .Where(s => s.IsValidFor(user, now))
            .Select(s => new SessionView(s.Id, s.CreatedAt, s.LastRefreshedAt, s.AbsoluteExpiresAt, s.AuthenticationMethods, s.UserAgent))
            .ToList();
        return new UserDetailsView(ListUsersHandler.Summarize(user), user.HasPassword, user.IsLockedOut(now), active);
    }
}
