using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Identity.Api.Hosting;
using Identity.Infrastructure.RateLimiting;
using Identity.Infrastructure.Telemetry;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.Extensions.Options;

namespace Identity.Api.Http;

public sealed class CsrfFilter(IAntiforgery antiforgery) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        try
        {
            await antiforgery.ValidateRequestAsync(context.HttpContext);
        }
        catch (AntiforgeryValidationException)
        {
            return Problems.Create(StatusCodes.Status400BadRequest, "CSRF validation failed.", "csrf_invalid");
        }

        return await next(context);
    }
}

public sealed class RateLimitFilter(string policy, bool partitionByUser) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        var settings = http.RequestServices.GetRequiredService<IOptions<RateLimitingOptions>>().Value;
        if (!settings.Enabled || !settings.Policies.TryGetValue(policy, out var limits))
        {
            return await next(context);
        }

        var store = http.RequestServices.GetRequiredService<IRateLimitStore>();
        var decision = await store.HitAsync(policy, Partition(http), limits.PermitLimit, TimeSpan.FromSeconds(limits.WindowSeconds), http.RequestAborted);
        if (decision.Allowed)
        {
            return await next(context);
        }

        http.RequestServices.GetRequiredService<IdentityTelemetry>().RateLimitRejected(policy);
        var retryAfter = Math.Max(1, (int)Math.Ceiling(decision.RetryAfter.TotalSeconds));
        http.Response.Headers.RetryAfter = retryAfter.ToString(CultureInfo.InvariantCulture);
        return decision.StoreUnavailable
            ? Problems.Create(StatusCodes.Status503ServiceUnavailable, "Rate limiting is temporarily unavailable.", "rate_limit_unavailable")
            : Problems.Create(StatusCodes.Status429TooManyRequests, "Too many requests.", "rate_limited");
    }

    private string Partition(HttpContext http)
    {
        if (partitionByUser && http.User.TryGetUserId(out var userId))
        {
            return $"u:{userId:N}";
        }

        var ip = http.Connection.RemoteIpAddress is { } address ? HttpRequestContext.Normalize(address).ToString() : "unknown";
        return "ip:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(ip)).AsSpan(0, 16)).ToLowerInvariant();
    }
}

public static class EndpointFilterExtensions
{
    public static RouteHandlerBuilder WithRateLimit(this RouteHandlerBuilder builder, string policy, bool partitionByUser = false) =>
        builder.AddEndpointFilter(new RateLimitFilter(policy, partitionByUser));

    public static RouteHandlerBuilder WithCsrf(this RouteHandlerBuilder builder) => builder.AddEndpointFilter<RouteHandlerBuilder, CsrfFilter>();
}
