using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Domain.Sessions;
using Identity.Domain.Users;
using Microsoft.Extensions.Options;

namespace Identity.Application.Services;

public sealed class SessionIssuer(IIdentityDbContext db, IAccessTokenIssuer tokens, IOptions<SessionLifetimeOptions> options, IRequestContext request)
{
    public IssuedSession Start(User user, IEnumerable<string> authenticationMethods, DateTimeOffset now)
    {
        var (raw, hash) = OpaqueToken.Create();
        var (session, token) = Session.Start(user, hash, authenticationMethods, request.UserAgent, options.Value.ToPolicy(), now);
        db.Sessions.Add(session);
        db.RefreshTokens.Add(token);
        user.MarkSignedIn(now);
        return Describe(user, session, raw, now);
    }

    public IssuedSession Describe(User user, Session session, string rawRefreshToken, DateTimeOffset now)
    {
        var access = tokens.Issue(user, session, now);
        return new IssuedSession(session.Id, user.Id, access.Token, access.ExpiresAt, rawRefreshToken, session.RefreshTokenExpiresAt);
    }
}
