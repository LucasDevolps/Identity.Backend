using System.Diagnostics;
using System.Net;
using Identity.Application.Abstractions;
using Identity.Application.Localization;
using Microsoft.AspNetCore.Localization;
using Microsoft.Extensions.Options;

namespace Identity.Api.Hosting;

public sealed class HttpRequestContext(IHttpContextAccessor accessor, IOptions<LocalizationOptions> localization) : IRequestContext
{
    public string? IpAddress => accessor.HttpContext?.Connection.RemoteIpAddress is { } ip ? Normalize(ip).ToString() : null;

    public string? TraceId => Activity.Current?.TraceId.ToHexString();

    public string? UserAgent => accessor.HttpContext?.Request.Headers.UserAgent.ToString() is { Length: > 0 } agent ? agent : null;

    public string Culture =>
        SupportedCultures.TryResolve(accessor.HttpContext?.Features.Get<IRequestCultureFeature>()?.RequestCulture.UICulture.Name, out var culture)
            ? culture.Name
            : SupportedCultures.ResolveOrDefault(localization.Value.DefaultCulture).Name;

    public static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
}
