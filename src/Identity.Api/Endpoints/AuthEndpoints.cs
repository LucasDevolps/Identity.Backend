using Identity.Api.Hosting;
using Identity.Api.Http;
using Identity.Api.Resources;
using Identity.Application.Common;
using Identity.Application.Features.Authentication;
using Identity.Application.Features.Passwords;
using Identity.Application.Features.Queries;
using Identity.Application.Services;
using Identity.Infrastructure.RateLimiting;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.Extensions.Options;

namespace Identity.Api.Endpoints;

public static class AuthEndpoints
{
    public static IEndpointRouteBuilder MapAuthEndpoints(this IEndpointRouteBuilder routes)
    {
        var group = routes.MapGroup("/api/auth").WithTags("Authentication");

        group.MapGet("/csrf", (HttpContext http, IAntiforgery antiforgery) =>
            TypedResults.Ok(new CsrfResponse(antiforgery.GetAndStoreTokens(http).RequestToken!)));

        group.MapPost("/login", LoginAsync).WithRateLimit(RateLimitPolicies.Login).WithCsrf().WithValidation<LoginRequest>().WithTurnstile();
        group.MapPost("/login/mfa", VerifyMfaAsync).WithRateLimit(RateLimitPolicies.Mfa).WithCsrf().WithValidation<MfaVerifyRequest>();
        group.MapPost("/login/mfa/enrollment", BeginEnrollmentAsync).WithRateLimit(RateLimitPolicies.Mfa).WithCsrf().WithValidation<MfaTokenRequest>();
        group.MapPost("/login/mfa/enrollment/confirm", CompleteEnrollmentAsync).WithRateLimit(RateLimitPolicies.Mfa).WithCsrf().WithValidation<MfaEnrollmentConfirmRequest>();
        group.MapPost("/refresh", RefreshAsync).WithRateLimit(RateLimitPolicies.Refresh).WithCsrf();
        group.MapPost("/logout", LogoutAsync).WithCsrf();
        group.MapPost("/logout-all", LogoutAllAsync).RequireAuthorization();
        group.MapGet("/me", MeAsync).RequireAuthorization();
        group.MapPost("/password/change", ChangePasswordAsync).RequireAuthorization()
            .WithRateLimit(RateLimitPolicies.PasswordChange, partitionByUser: true).WithValidation<ChangePasswordRequest>();
        group.MapPost("/password/forgot", ForgotPasswordAsync).WithRateLimit(RateLimitPolicies.PasswordForgot).WithValidation<ForgotPasswordRequest>();
        group.MapPost("/password/reset", ResetPasswordAsync).WithRateLimit(RateLimitPolicies.PasswordReset).WithValidation<ResetPasswordRequest>();
        return routes;
    }

    private static async Task<IResult> LoginAsync(LoginRequest request, LoginHandler handler, HttpContext http, CancellationToken cancellationToken)
    {
        var outcome = await handler.HandleAsync(new LoginCommand(request.Email!, request.Password!), cancellationToken);
        return outcome switch
        {
            LoginAuthenticated authenticated => IssueSession(http, authenticated.Session),
            LoginMfaRequired mfa => TypedResults.Ok(AuthResponse.Challenge("mfa_required", mfa.Challenge)),
            LoginMfaEnrollmentRequired enrollment => TypedResults.Ok(AuthResponse.Challenge("mfa_enrollment_required", enrollment.Challenge)),
            _ => Problems.InvalidCredentials(),
        };
    }

    private static async Task<IResult> VerifyMfaAsync(MfaVerifyRequest request, VerifyMfaHandler handler, HttpContext http, CancellationToken cancellationToken)
    {
        var result = await handler.HandleAsync(new VerifyMfaCommand(request.MfaToken!, request.Code, request.RecoveryCode), cancellationToken);
        return result.Succeeded ? IssueSession(http, result.Value!) : Problems.InvalidCredentials();
    }

    private static async Task<IResult> BeginEnrollmentAsync(MfaTokenRequest request, BeginMfaEnrollmentHandler handler, CancellationToken cancellationToken)
    {
        var result = await handler.HandleAsync(new BeginMfaEnrollmentCommand(request.MfaToken!), cancellationToken);
        return result.Succeeded
            ? TypedResults.Ok(new TotpSetupResponse(result.Value!.Secret, result.Value.ProvisioningUri))
            : Problems.InvalidCredentials();
    }

    private static async Task<IResult> CompleteEnrollmentAsync(MfaEnrollmentConfirmRequest request, CompleteMfaEnrollmentHandler handler, HttpContext http, CancellationToken cancellationToken)
    {
        var result = await handler.HandleAsync(new CompleteMfaEnrollmentCommand(request.MfaToken!, request.Code!), cancellationToken);
        return result.Succeeded ? IssueSession(http, result.Value!.Session, result.Value.RecoveryCodes) : Problems.InvalidCredentials();
    }

    private static async Task<IResult> RefreshAsync(RefreshSessionHandler handler, HttpContext http, CancellationToken cancellationToken)
    {
        var result = await handler.HandleAsync(new RefreshSessionCommand(RefreshCookie.Read(http)), cancellationToken);
        if (!result.Succeeded)
        {
            RefreshCookie.Delete(http);
            return Problems.InvalidCredentials();
        }

        return IssueSession(http, result.Value!);
    }

    private static async Task<IResult> LogoutAsync(LogoutHandler handler, HttpContext http, CancellationToken cancellationToken)
    {
        await handler.HandleAsync(new LogoutCommand(RefreshCookie.Read(http), null, null), cancellationToken);
        RefreshCookie.Delete(http);
        return TypedResults.NoContent();
    }

    private static async Task<IResult> LogoutAllAsync(LogoutAllHandler handler, HttpContext http, CancellationToken cancellationToken)
    {
        if (!http.User.TryGetUserId(out var userId))
        {
            return TypedResults.Unauthorized();
        }

        await handler.HandleAsync(new LogoutAllCommand(userId), cancellationToken);
        RefreshCookie.Delete(http);
        return TypedResults.NoContent();
    }

    private static async Task<IResult> MeAsync(GetCurrentUserHandler handler, HttpContext http, CancellationToken cancellationToken)
    {
        if (!http.User.TryGetUserId(out var userId))
        {
            return TypedResults.Unauthorized();
        }

        var user = await handler.HandleAsync(userId, cancellationToken);
        return user is null ? TypedResults.Unauthorized() : TypedResults.Ok(user);
    }

    private static async Task<IResult> ChangePasswordAsync(
        ChangePasswordRequest request,
        ChangePasswordHandler handler,
        IOptions<PasswordPolicyOptions> policy,
        HttpContext http,
        CancellationToken cancellationToken)
    {
        if (!http.User.TryGetUserId(out var userId))
        {
            return TypedResults.Unauthorized();
        }

        var result = await handler.HandleAsync(new ChangePasswordCommand(userId, request.CurrentPassword!, request.NewPassword!), cancellationToken);
        if (!result.Succeeded)
        {
            return Problems.FromResult(result, policy.Value);
        }

        RefreshCookie.Delete(http);
        return TypedResults.NoContent();
    }

    private static async Task<IResult> ForgotPasswordAsync(ForgotPasswordRequest request, ForgotPasswordHandler handler, CancellationToken cancellationToken)
    {
        await handler.HandleAsync(new ForgotPasswordCommand(request.Email!), cancellationToken);
        return TypedResults.Accepted((string?)null, new AcceptedResponse(ApiMessages.ForgotPasswordAccepted));
    }

    private static async Task<IResult> ResetPasswordAsync(ResetPasswordRequest request, ResetPasswordHandler handler, IOptions<PasswordPolicyOptions> policy, CancellationToken cancellationToken)
    {
        var result = await handler.HandleAsync(new ResetPasswordCommand(request.Token!, request.NewPassword!), cancellationToken);
        return result.Succeeded ? TypedResults.NoContent() : Problems.FromResult(result, policy.Value);
    }

    private static IResult IssueSession(HttpContext http, IssuedSession session, IReadOnlyList<string>? recoveryCodes = null)
    {
        RefreshCookie.Write(http, session.RefreshToken, session.RefreshTokenExpiresAt);
        return TypedResults.Ok(AuthResponse.Authenticated(session, recoveryCodes));
    }
}
