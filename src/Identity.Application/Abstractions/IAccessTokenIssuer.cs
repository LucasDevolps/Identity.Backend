using Identity.Domain.Sessions;
using Identity.Domain.Users;

namespace Identity.Application.Abstractions;

public interface IAccessTokenIssuer
{
    IssuedAccessToken Issue(User user, Session session, DateTimeOffset now);
}
