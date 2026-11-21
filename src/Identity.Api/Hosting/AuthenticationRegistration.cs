using Identity.Api.Endpoints;
using Identity.Api.Resources;
using Identity.Api.Security;
using Identity.Application.Features.Queries;
using Identity.Application.Localization;
using Identity.Infrastructure.Security;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;

namespace Identity.Api.Hosting;

public static class AuthenticationRegistration
{
    public static void AddAuthentication(IServiceCollection services)
    {
        services.AddAuthentication(options =>
            {
                options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
                options.DefaultForbidScheme = JwtBearerDefaults.AuthenticationScheme;
            })
            .AddJwtBearer()
            .AddScheme<AuthenticationSchemeOptions, ServiceClientAuthenticationHandler>(ServiceClientDefaults.Scheme, _ => { });

        services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
            .Configure<SigningKeyStore, IOptions<JwtOptions>, TimeProvider>((options, keys, jwt, clock) =>
            {
                options.MapInboundClaims = false;
                options.SaveToken = false;
                options.TokenHandlers.Clear();
                options.TokenHandlers.Add(AccessTokenValidation.CreateHandler());
                options.TokenValidationParameters = AccessTokenValidation.Create(jwt.Value, keys, clock);
                options.Events = new JwtBearerEvents { OnTokenValidated = ValidateSessionAsync };
            });

        services.AddSingleton<IAuthorizationHandler, AdministratorMfaHandler>();
        services.AddAuthorizationBuilder()
            .SetDefaultPolicy(new AuthorizationPolicyBuilder(JwtBearerDefaults.AuthenticationScheme).RequireAuthenticatedUser().Build())
            .AddPolicy(AdminEndpoints.AdministratorPolicy, policy => policy
                .AddAuthenticationSchemes(JwtBearerDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser()
                .RequireRole(IdentityClaims.AdministratorRole)
                .AddRequirements(new AdministratorMfaRequirement()))
            .AddPolicy(ServiceClientDefaults.Policy, policy => policy
                .AddAuthenticationSchemes(ServiceClientDefaults.Scheme)
                .RequireAuthenticatedUser()
                .RequireClaim(ServiceClientDefaults.ClientIdClaim));
    }

    private static async Task ValidateSessionAsync(TokenValidatedContext context)
    {
        var principal = context.Principal!;
        if (principal.FindAll(IdentityClaims.Subject).Count() != 1 || principal.FindAll(IdentityClaims.SessionId).Count() != 1 ||
            !principal.TryGetUserId(out var userId) || principal.SessionId() is not { } sessionId)
        {
            context.Fail(Text(context, nameof(ApiMessages.AuthTokenWithoutSession)));
            return;
        }

        var sessions = context.HttpContext.RequestServices.GetRequiredService<SessionStatusHandler>();
        if (!await sessions.IsActiveAsync(userId, sessionId, context.HttpContext.RequestAborted))
        {
            context.Fail(Text(context, nameof(ApiMessages.AuthSessionInactive)));
        }
    }

    private static string Text(TokenValidatedContext context, string name) =>
        context.HttpContext.RequestServices.GetRequiredService<OperatorLocale>().Text(ApiMessages.ResourceManager, name);
}
