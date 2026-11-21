using Identity.Api.Hosting;
using Identity.Api.Resources;
using Identity.Application.Common;
using Identity.Infrastructure.Turnstile;
using Microsoft.Extensions.Options;

namespace Identity.Api.Http;

public sealed class TurnstileFilter(IOptions<TurnstileOptions> options, ITurnstileVerifier verifier) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(next);
        if (!options.Value.Enabled)
        {
            return await next(context);
        }

        var http = context.HttpContext;
        var token = context.Arguments.OfType<LoginRequest>().FirstOrDefault()?.TurnstileToken ?? string.Empty;
        var remoteIp = http.Connection.RemoteIpAddress is { } address ? HttpRequestContext.Normalize(address).ToString() : null;
        var verification = await verifier.VerifyAsync(token, remoteIp, http.RequestAborted);
        return verification.Outcome switch
        {
            TurnstileOutcome.Passed => await next(context),
            TurnstileOutcome.Rejected => Problems.Create(StatusCodes.Status400BadRequest, ApiMessages.ProblemTurnstileFailed, ErrorCodes.TurnstileFailed),
            _ => Problems.Create(StatusCodes.Status503ServiceUnavailable, ApiMessages.ProblemTurnstileUnavailable, ErrorCodes.TurnstileUnavailable),
        };
    }
}
