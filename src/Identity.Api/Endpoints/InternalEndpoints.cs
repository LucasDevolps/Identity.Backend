using Identity.Api.Http;
using Identity.Api.Security;
using Identity.Application.Features.Queries;

namespace Identity.Api.Endpoints;

public static class InternalEndpoints
{
    public static IEndpointRouteBuilder MapInternalEndpoints(this IEndpointRouteBuilder routes, string? requiredHost)
    {
        var group = routes.MapGroup("/internal").WithTags("Internal").RequireAuthorization(ServiceClientDefaults.Policy);
        if (!string.IsNullOrWhiteSpace(requiredHost))
        {
            group.RequireHost(requiredHost);
        }

        group.MapPost("/sessions/validate", async (SessionValidationRequest request, SessionStatusHandler handler, CancellationToken cancellationToken) =>
        {
            var status = await handler.InspectAsync(request.AccessToken, cancellationToken);
            return TypedResults.Ok(new SessionValidationResponse(status.Active, status.UserId?.ToString(), status.SessionId?.ToString(), status.ExpiresAt));
        });
        return routes;
    }
}
