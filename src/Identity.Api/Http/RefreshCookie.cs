using Identity.Api.Hosting;
using Microsoft.Extensions.Options;

namespace Identity.Api.Http;

public static class RefreshCookie
{
    public static string? Read(HttpContext context) =>
        context.Request.Cookies.TryGetValue(Settings(context).RefreshTokenName, out var value) ? value : null;

    public static void Write(HttpContext context, string value, DateTimeOffset expiresAt)
    {
        var settings = Settings(context);
        context.Response.Cookies.Append(settings.RefreshTokenName, value, Options(settings, expiresAt));
    }

    public static void Delete(HttpContext context)
    {
        var settings = Settings(context);
        context.Response.Cookies.Delete(settings.RefreshTokenName, Options(settings, null));
    }

    private static CookieSettings Settings(HttpContext context) =>
        context.RequestServices.GetRequiredService<IOptions<CookieSettings>>().Value;

    private static CookieOptions Options(CookieSettings settings, DateTimeOffset? expiresAt) => new()
    {
        HttpOnly = true,
        Secure = true,
        SameSite = settings.SameSite,
        Path = settings.Path,
        Domain = string.IsNullOrEmpty(settings.Domain) ? null : settings.Domain,
        Expires = expiresAt,
        IsEssential = true,
    };
}
