using Identity.Application.Abstractions;
using Identity.Domain.Users;
using Microsoft.EntityFrameworkCore;

namespace Identity.Application.Features.Queries;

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
