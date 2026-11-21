using System.Diagnostics;
using System.Net;
using Identity.Application.Abstractions;

namespace Identity.Api.Hosting;

public sealed class HttpRequestContext(IHttpContextAccessor accessor) : IRequestContext
{
    public string? IpAddress => accessor.HttpContext?.Connection.RemoteIpAddress is { } ip ? Normalize(ip).ToString() : null;

    public string? TraceId => Activity.Current?.TraceId.ToHexString();

    public string? UserAgent => accessor.HttpContext?.Request.Headers.UserAgent.ToString() is { Length: > 0 } agent ? agent : null;

    public static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
}
