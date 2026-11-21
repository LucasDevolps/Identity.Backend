using Identity.Application.Abstractions;
using Microsoft.EntityFrameworkCore;

namespace Identity.Application.Features.Queries;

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
