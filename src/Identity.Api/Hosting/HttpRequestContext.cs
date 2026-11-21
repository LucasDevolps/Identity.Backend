using System.Diagnostics;
using System.Net;
using System.Security.Claims;
using Identity.Application.Abstractions;
using Identity.Infrastructure.Security;

namespace Identity.Api.Hosting;

public sealed class HttpRequestContext(IHttpContextAccessor accessor) : IRequestContext
{
    public string? IpAddress => accessor.HttpContext?.Connection.RemoteIpAddress is { } ip ? Normalize(ip).ToString() : null;

    public string? TraceId => Activity.Current?.TraceId.ToHexString();

    public string? UserAgent => accessor.HttpContext?.Request.Headers.UserAgent.ToString() is { Length: > 0 } agent ? agent : null;

    public static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
}

public static class PrincipalExtensions
{
    public static bool TryGetUserId(this ClaimsPrincipal principal, out Guid userId) =>
        Guid.TryParse(principal.FindFirstValue(IdentityClaims.Subject), out userId);

    public static Guid? SessionId(this ClaimsPrincipal principal) =>
        Guid.TryParse(principal.FindFirstValue(IdentityClaims.SessionId), out var id) ? id : null;
}
