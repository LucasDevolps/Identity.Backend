using System.Globalization;
using Identity.Api.Hosting;
using Identity.Api.Resources;
using Identity.Application.Common;
using Identity.Infrastructure.RateLimiting;
using Identity.Infrastructure.Telemetry;
using Microsoft.Extensions.Options;

namespace Identity.Api.Http;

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
        var partition = Partition(http, http.RequestServices.GetRequiredService<RateLimitPartitioner>());
        var decision = await store.HitAsync(policy, partition, limits.PermitLimit, TimeSpan.FromSeconds(limits.WindowSeconds), http.RequestAborted);
        if (decision.Allowed || (decision.StoreUnavailable && settings.FailureModeFor(policy) == RedisFailureMode.FailOpen))
        {
            return await next(context);
        }

        http.RequestServices.GetRequiredService<IdentityTelemetry>().RateLimitRejected(policy);
        var retryAfter = Math.Max(1, (int)Math.Ceiling(decision.RetryAfter.TotalSeconds));
        http.Response.Headers.RetryAfter = retryAfter.ToString(CultureInfo.InvariantCulture);
        return decision.StoreUnavailable
            ? Problems.Create(StatusCodes.Status503ServiceUnavailable, ApiMessages.ProblemRateLimitUnavailable, ErrorCodes.RateLimitUnavailable)
            : Problems.Create(StatusCodes.Status429TooManyRequests, ApiMessages.ProblemRateLimited, ErrorCodes.RateLimited);
    }

    private string Partition(HttpContext http, RateLimitPartitioner partitioner)
    {
        if (partitionByUser && http.User.TryGetUserId(out var userId))
        {
            return partitioner.Partition(RateLimitPartitioner.UserKind, userId.ToString("N"));
        }

        var ip = http.Connection.RemoteIpAddress is { } address ? HttpRequestContext.Normalize(address).ToString() : "unknown";
        return partitioner.Partition(RateLimitPartitioner.IpKind, ip);
    }
}
