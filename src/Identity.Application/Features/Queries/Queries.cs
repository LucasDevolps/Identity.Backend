using Identity.Application.Abstractions;
using Identity.Domain.Users;
using Microsoft.EntityFrameworkCore;

namespace Identity.Application.Features.Queries;

public sealed record CurrentUserView(Guid Id, string Email, string DisplayName, bool IsAdministrator, bool MfaEnabled, int RemainingRecoveryCodes);

public sealed record UserSummaryView(Guid Id, string Email, string DisplayName, bool IsAdministrator, string Status, bool MfaEnabled, DateTimeOffset CreatedAt, DateTimeOffset? LastLoginAt);

public sealed record SessionView(Guid Id, DateTimeOffset CreatedAt, DateTimeOffset LastRefreshedAt, DateTimeOffset AbsoluteExpiresAt, string AuthenticationMethods, string? UserAgent);

public sealed record UserDetailsView(UserSummaryView User, bool HasPassword, bool LockedOut, IReadOnlyList<SessionView> ActiveSessions);

public sealed record UserPage(IReadOnlyList<UserSummaryView> Items, int Page, int PageSize, int Total);

public sealed record ListUsersQuery(int Page, int PageSize, string? Search);

public sealed record SessionStatus(bool Active, Guid? UserId, Guid? SessionId, DateTimeOffset? ExpiresAt);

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

public sealed class ListUsersHandler(IIdentityDbContext db)
{
    public const int MaxPageSize = 100;

    public async Task<UserPage> HandleAsync(ListUsersQuery query, CancellationToken cancellationToken)
    {
        var page = Math.Max(1, query.Page);
        var size = Math.Clamp(query.PageSize, 1, MaxPageSize);
        var users = db.Users.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(query.Search))
        {
            var term = EmailAddress.Normalize(query.Search);
            users = users.Where(u => u.NormalizedEmail.Contains(term) || u.DisplayName.Contains(query.Search.Trim()));
        }

        var total = await users.CountAsync(cancellationToken);
        var items = await users.OrderBy(u => u.NormalizedEmail).Skip((page - 1) * size).Take(size).ToListAsync(cancellationToken);
        return new UserPage(items.Select(Summarize).ToList(), page, size, total);
    }

    internal static UserSummaryView Summarize(User user) =>
        new(user.Id, user.Email, user.DisplayName, user.IsAdministrator, user.Status.ToString(), user.MfaEnabled, user.CreatedAt, user.LastLoginAt);
}

public sealed class SessionStatusHandler(IIdentityDbContext db, IAccessTokenReader reader, TimeProvider clock)
{
    public async Task<bool> IsActiveAsync(Guid userId, Guid sessionId, CancellationToken cancellationToken)
    {
        var row = await (
                from session in db.Sessions.AsNoTracking()
                join user in db.Users.AsNoTracking() on session.UserId equals user.Id
                where session.Id == sessionId && session.UserId == userId
                select new { session, user })
            .SingleOrDefaultAsync(cancellationToken);
        return row is not null && row.session.IsValidFor(row.user, clock.GetUtcNow());
    }

    public async Task<SessionStatus> InspectAsync(string? accessToken, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(accessToken))
        {
            return new SessionStatus(false, null, null, null);
        }

        var subject = await reader.ReadAsync(accessToken, cancellationToken);
        if (subject is null || !await IsActiveAsync(subject.UserId, subject.SessionId, cancellationToken))
        {
            return new SessionStatus(false, null, null, null);
        }

        return new SessionStatus(true, subject.UserId, subject.SessionId, subject.ExpiresAt);
    }
}
