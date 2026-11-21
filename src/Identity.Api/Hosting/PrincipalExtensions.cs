using System.Security.Claims;
using Identity.Infrastructure.Security;

namespace Identity.Api.Hosting;

public static class PrincipalExtensions
{
    public static bool TryGetUserId(this ClaimsPrincipal principal, out Guid userId) =>
        Guid.TryParse(principal.FindFirstValue(IdentityClaims.Subject), out userId);

    public static Guid? SessionId(this ClaimsPrincipal principal) =>
        Guid.TryParse(principal.FindFirstValue(IdentityClaims.SessionId), out var id) ? id : null;
}
