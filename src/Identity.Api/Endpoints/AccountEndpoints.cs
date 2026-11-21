using Identity.Api.Hosting;
using Identity.Api.Http;
using Identity.Application.Features.Account;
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
