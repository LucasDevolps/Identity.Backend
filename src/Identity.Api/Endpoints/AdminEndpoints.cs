using Identity.Api.Hosting;
using Identity.Api.Http;
using Identity.Application.Features.Administration;
using Identity.Application.Features.Queries;

namespace Identity.Api.Endpoints;

public static class AdminEndpoints
{
    public const string AdministratorPolicy = "IdentityAdministrator";

    public static IEndpointRouteBuilder MapAdminEndpoints(this IEndpointRouteBuilder routes)
    {
        var group = routes.MapGroup("/api/admin/users").WithTags("Administration").RequireAuthorization(AdministratorPolicy);

        group.MapGet("/", async (int? page, int? pageSize, string? search, ListUsersHandler handler, CancellationToken cancellationToken) =>
            TypedResults.Ok(await handler.HandleAsync(new ListUsersQuery(page ?? 1, pageSize ?? 25, search), cancellationToken)));

        group.MapGet("/{id:guid}", async (Guid id, GetUserHandler handler, CancellationToken cancellationToken) =>
            await handler.HandleAsync(id, cancellationToken) is { } user ? Results.Ok(user) : Problems.Create(StatusCodes.Status404NotFound, "Not found.", "not_found"));

        group.MapPost("/", async (CreateUserRequest request, CreateUserHandler handler, HttpContext http, CancellationToken cancellationToken) =>
        {
            if (!RequestLimits.IsPresent(request.Email, RequestLimits.MaxEmailLength) || string.IsNullOrWhiteSpace(request.DisplayName))
            {
                return Problems.Validation("email", "displayName");
            }

            http.User.TryGetUserId(out var actor);
            var result = await handler.HandleAsync(new CreateUserCommand(request.Email!, request.DisplayName!, request.IsAdministrator, actor), cancellationToken);
            return result.Succeeded
                ? Results.Created($"/api/admin/users/{result.Value!.Id}", result.Value)
                : Problems.FromResult(result);
        });

        group.MapPost("/{id:guid}/disable", async (Guid id, DisableUserHandler handler, HttpContext http, CancellationToken cancellationToken) =>
        {
            http.User.TryGetUserId(out var actor);
            var result = await handler.HandleAsync(new SetUserStatusCommand(id, actor), cancellationToken);
            return result.Succeeded ? Results.NoContent() : Problems.FromResult(result);
        });

        group.MapPost("/{id:guid}/enable", async (Guid id, EnableUserHandler handler, HttpContext http, CancellationToken cancellationToken) =>
        {
            http.User.TryGetUserId(out var actor);
            var result = await handler.HandleAsync(new SetUserStatusCommand(id, actor), cancellationToken);
            return result.Succeeded ? Results.NoContent() : Problems.FromResult(result);
        });

        group.MapPost("/{id:guid}/sessions/revoke", async (Guid id, RevokeUserSessionsHandler handler, HttpContext http, CancellationToken cancellationToken) =>
        {
            http.User.TryGetUserId(out var actor);
            var result = await handler.HandleAsync(new RevokeUserSessionsCommand(id, actor), cancellationToken);
            return result.Succeeded ? Results.NoContent() : Problems.FromResult(result);
        });

        return routes;
    }
}
