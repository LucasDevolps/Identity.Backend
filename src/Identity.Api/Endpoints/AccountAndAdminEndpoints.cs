using Identity.Api.Hosting;
using Identity.Api.Http;
using Identity.Api.Security;
using Identity.Application.Features.Account;
using Identity.Application.Features.Administration;
using Identity.Application.Features.Queries;
using Identity.Infrastructure.RateLimiting;

namespace Identity.Api.Endpoints;

public static class AccountEndpoints
{
    public static IEndpointRouteBuilder MapAccountEndpoints(this IEndpointRouteBuilder routes)
    {
        var group = routes.MapGroup("/api/account/mfa").WithTags("Account").RequireAuthorization();
        group.MapPost("/totp/setup", StartSetupAsync).WithRateLimit(RateLimitPolicies.Mfa, partitionByUser: true);
        group.MapPost("/totp/confirm", ConfirmSetupAsync).WithRateLimit(RateLimitPolicies.Mfa, partitionByUser: true);
        group.MapPost("/disable", DisableAsync).WithRateLimit(RateLimitPolicies.Mfa, partitionByUser: true);
        group.MapPost("/recovery-codes", RegenerateCodesAsync).WithRateLimit(RateLimitPolicies.Mfa, partitionByUser: true);
        return routes;
    }

    private static async Task<IResult> StartSetupAsync(PasswordConfirmationRequest request, StartTotpSetupHandler handler, HttpContext http, CancellationToken cancellationToken)
    {
        if (!RequestLimits.IsPresent(request.Password, RequestLimits.MaxSecretLength))
        {
            return Problems.Validation("password");
        }

        if (!http.User.TryGetUserId(out var userId))
        {
            return TypedResults.Unauthorized();
        }

        var result = await handler.HandleAsync(new StartTotpSetupCommand(userId, request.Password!), cancellationToken);
        return result.Succeeded ? TypedResults.Ok(new TotpSetupResponse(result.Value!.Secret, result.Value.ProvisioningUri)) : Problems.FromResult(result);
    }

    private static async Task<IResult> ConfirmSetupAsync(CodeRequest request, ConfirmTotpSetupHandler handler, HttpContext http, CancellationToken cancellationToken)
    {
        if (!RequestLimits.IsPresent(request.Code, RequestLimits.MaxCodeLength))
        {
            return Problems.Validation("code");
        }

        if (!http.User.TryGetUserId(out var userId))
        {
            return TypedResults.Unauthorized();
        }

        var result = await handler.HandleAsync(new ConfirmTotpSetupCommand(userId, request.Code!), cancellationToken);
        return result.Succeeded ? TypedResults.Ok(new RecoveryCodesResponse(result.Value!)) : Problems.FromResult(result);
    }

    private static async Task<IResult> DisableAsync(DisableMfaRequest request, DisableMfaHandler handler, HttpContext http, CancellationToken cancellationToken)
    {
        if (!RequestLimits.IsPresent(request.Password, RequestLimits.MaxSecretLength) || !RequestLimits.IsPresent(request.Code, RequestLimits.MaxCodeLength))
        {
            return Problems.Validation("password", "code");
        }

        if (!http.User.TryGetUserId(out var userId))
        {
            return TypedResults.Unauthorized();
        }

        var result = await handler.HandleAsync(new DisableMfaCommand(userId, request.Password!, request.Code!), cancellationToken);
        if (!result.Succeeded)
        {
            return Problems.FromResult(result);
        }

        RefreshCookie.Delete(http);
        return TypedResults.NoContent();
    }

    private static async Task<IResult> RegenerateCodesAsync(CodeRequest request, RegenerateRecoveryCodesHandler handler, HttpContext http, CancellationToken cancellationToken)
    {
        if (!RequestLimits.IsPresent(request.Code, RequestLimits.MaxCodeLength))
        {
            return Problems.Validation("code");
        }

        if (!http.User.TryGetUserId(out var userId))
        {
            return TypedResults.Unauthorized();
        }

        var result = await handler.HandleAsync(new RegenerateRecoveryCodesCommand(userId, request.Code!), cancellationToken);
        return result.Succeeded ? TypedResults.Ok(new RecoveryCodesResponse(result.Value!)) : Problems.FromResult(result);
    }
}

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
