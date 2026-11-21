using System.Net;
using System.Text.Json.Serialization;
using Identity.Api.Endpoints;
using Identity.Api.Http;
using Identity.Api.Security;
using Identity.Application;
using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Features.Queries;
using Identity.Application.Services;
using Identity.Infrastructure;
using Identity.Infrastructure.Persistence;
using Identity.Infrastructure.Security;
using Identity.Infrastructure.Telemetry;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Options;
using OpenTelemetry;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;

namespace Identity.Api.Hosting;

public static class ServiceRegistration
{
    public static WebApplicationBuilder AddIdentityApi(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        var services = builder.Services;
        services.AddSingleton(TimeProvider.System);
        services.AddHttpContextAccessor();
        services.AddScoped<IRequestContext, HttpRequestContext>();
        services.AddIdentityApplication();
        services.AddIdentityPersistence();
        services.AddIdentitySecurity(builder.Configuration);
        services.AddIdentityEmail(backgroundDispatch: true);
        services.AddIdentityRateLimiting();
        services.AddHostedService<StartupGuard>();
        services.AddSingleton<CleanupService>();
        services.AddHostedService(provider => provider.GetRequiredService<CleanupService>());

        BindApplicationOptions(services);
        BindApiOptions(services);

        services.ConfigureHttpJsonOptions(options =>
        {
            options.SerializerOptions.UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow;
            options.SerializerOptions.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
        });
        services.AddProblemDetails();
        services.AddOpenApi();

        services.AddAntiforgery();
        services.AddOptions<AntiforgeryOptions>().Configure<IOptions<CookieSettings>>((options, cookies) =>
        {
            options.HeaderName = "X-CSRF-TOKEN";
            options.SuppressXFrameOptionsHeader = true;
            options.Cookie.Name = cookies.Value.CsrfName;
            options.Cookie.HttpOnly = true;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            options.Cookie.SameSite = cookies.Value.SameSite;
            options.Cookie.Path = cookies.Value.Path;
            options.Cookie.Domain = string.IsNullOrEmpty(cookies.Value.Domain) ? null : cookies.Value.Domain;
        });

        services.AddCors();
        services.AddOptions<CorsOptions>().Configure<IOptions<CorsSettings>>((options, cors) =>
            options.AddPolicy(CorsSettings.PolicyName, policy => policy
                .WithOrigins([.. cors.Value.AllowedOrigins])
                .AllowCredentials()
                .WithHeaders("Content-Type", "Authorization", "X-CSRF-TOKEN")
                .WithMethods("GET", "POST")
                .SetPreflightMaxAge(TimeSpan.FromMinutes(10))));

        services.AddOptions<ForwardedHeadersOptions>().Configure<IOptions<ReverseProxySettings>>((options, proxy) =>
        {
            options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            options.ForwardLimit = proxy.Value.ForwardLimit;
            options.KnownProxies.Clear();
            options.KnownIPNetworks.Clear();
            foreach (var address in proxy.Value.KnownProxies)
            {
                options.KnownProxies.Add(IPAddress.Parse(address));
            }

            foreach (var network in proxy.Value.KnownNetworks)
            {
                options.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(network));
            }
        });

        AddAuthentication(services);
        AddTelemetry(builder);

        services.AddHealthChecks()
            .AddCheck("self", () => Microsoft.Extensions.Diagnostics.HealthChecks.HealthCheckResult.Healthy(), tags: ["live"])
            .AddCheck<SqlServerHealthCheck>("sqlserver", tags: ["ready"])
            .AddCheck<RedisHealthCheck>("redis", tags: ["ready"]);
        return builder;
    }

    public static WebApplication UseIdentityApi(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        app.UseForwardedHeaders();
        app.UseMiddleware<SecurityHeadersMiddleware>();
        app.UseExceptionHandler();
        app.UseCors(CorsSettings.PolicyName);
        app.UseAuthentication();
        app.UseAuthorization();

        if (app.Configuration.GetValue<bool>("OpenApi:Enabled"))
        {
            app.MapOpenApi("/openapi/{documentName}.json");
        }

        app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = check => check.Tags.Contains("live") });
        app.MapHealthChecks("/health/ready", new HealthCheckOptions { Predicate = check => check.Tags.Contains("ready") });
        app.MapWellKnownEndpoints();
        app.MapAuthEndpoints();
        app.MapAccountEndpoints();
        app.MapAdminEndpoints();
        app.MapInternalEndpoints(app.Services.GetRequiredService<IOptions<InternalEndpointsSettings>>().Value.RequiredHost);
        return app;
    }

    private static void BindApplicationOptions(IServiceCollection services)
    {
        services.AddOptions<SessionLifetimeOptions>().BindConfiguration(SessionLifetimeOptions.SectionName)
            .Validate(o => IsValid(() => o.ToPolicy()), "Session options are invalid.").ValidateOnStart();
        services.AddOptions<LockoutOptions>().BindConfiguration(LockoutOptions.SectionName)
            .Validate(o => IsValid(() => o.ToPolicy()), "Lockout options are invalid.").ValidateOnStart();
        services.AddOptions<MfaOptions>().BindConfiguration(MfaOptions.SectionName)
            .Validate(o => !string.IsNullOrWhiteSpace(o.Issuer) && o.ChallengeMinutes is >= 1 and <= 15 && o.MaxAttempts is >= 1 and <= 10 && o.AllowedTimeStepDrift is >= 0 and <= 2, "Mfa options are invalid.")
            .ValidateOnStart();
        services.AddOptions<PasswordPolicyOptions>().BindConfiguration(PasswordPolicyOptions.SectionName)
            .Validate(o => o.MinLength >= 8 && o.MaxLength >= o.MinLength && o.MaxLength <= 1024, "PasswordPolicy options are invalid.").ValidateOnStart();
        services.AddOptions<PasswordResetOptions>().BindConfiguration(PasswordResetOptions.SectionName)
            .Validate(o => o.TokenMinutes is >= 5 and <= 60 && o.ActivationTokenHours is >= 1 and <= 168, "PasswordReset lifetimes are invalid.")
            .Validate(o => IsLinkTemplate(o.ResetLinkTemplate) && (string.IsNullOrEmpty(o.ActivationLinkTemplate) || IsLinkTemplate(o.ActivationLinkTemplate)),
                "PasswordReset link templates must be absolute http(s) URLs that contain {token}.")
            .ValidateOnStart();
    }

    private static void BindApiOptions(IServiceCollection services)
    {
        services.AddOptions<CookieSettings>().BindConfiguration(CookieSettings.SectionName)
            .Validate(o => o.IsValid(out _), "Cookies options are invalid (__Host- cookies need Path=/ and no Domain; SameSite must be Strict or Lax).").ValidateOnStart();
        services.AddOptions<CorsSettings>().BindConfiguration(CorsSettings.SectionName)
            .Validate(o => o.IsValid(), "Cors:AllowedOrigins must contain explicit origins (scheme://host[:port]) without wildcards or paths.").ValidateOnStart();
        services.AddOptions<ReverseProxySettings>().BindConfiguration(ReverseProxySettings.SectionName)
            .Validate(o => o.KnownProxies.All(p => IPAddress.TryParse(p, out _)) && o.KnownNetworks.All(n => System.Net.IPNetwork.TryParse(n, out _)) && o.ForwardLimit is >= 1 and <= 5,
                "ReverseProxy settings are invalid.").ValidateOnStart();
        services.AddOptions<ServiceClientsSettings>().BindConfiguration(ServiceClientsSettings.SectionName)
            .Validate(o => o.Clients.All(c => !string.IsNullOrWhiteSpace(c.Id) && c.SecretSha256.Length == 64), "ServiceClients entries need an Id and a SHA-256 hex secret hash.")
            .ValidateOnStart();
        services.AddOptions<InternalEndpointsSettings>().BindConfiguration(InternalEndpointsSettings.SectionName);
        services.AddOptions<WellKnownSettings>().BindConfiguration(WellKnownSettings.SectionName);
        services.AddOptions<DatabaseSettings>().BindConfiguration(DatabaseSettings.SectionName);
    }

    private static void AddAuthentication(IServiceCollection services)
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
            context.Fail("The token does not carry a valid subject and session.");
            return;
        }

        var sessions = context.HttpContext.RequestServices.GetRequiredService<SessionStatusHandler>();
        if (!await sessions.IsActiveAsync(userId, sessionId, context.HttpContext.RequestAborted))
        {
            context.Fail("The session is no longer active.");
        }
    }

    private static void AddTelemetry(WebApplicationBuilder builder)
    {
        var telemetry = builder.Services.AddOpenTelemetry()
            .ConfigureResource(resource => resource.AddService("identity-backend"))
            .WithTracing(tracing => tracing
                .AddSource(IdentityTelemetry.ActivitySourceName)
                .AddAspNetCoreInstrumentation(options => options.Filter = context => !context.Request.Path.StartsWithSegments("/health"))
                .AddHttpClientInstrumentation()
                .AddSqlClientInstrumentation())
            .WithMetrics(metrics => metrics
                .AddMeter(IdentityTelemetry.MeterName)
                .AddAspNetCoreInstrumentation()
                .AddHttpClientInstrumentation()
                .AddRuntimeInstrumentation());
        builder.Logging.AddOpenTelemetry(options =>
        {
            options.IncludeScopes = true;
            options.IncludeFormattedMessage = true;
        });
        if (!string.IsNullOrWhiteSpace(builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"]))
        {
            telemetry.UseOtlpExporter();
        }
    }

    private static bool IsValid(Action validate)
    {
        try
        {
            validate();
            return true;
        }
        catch (Identity.Domain.DomainException)
        {
            return false;
        }
    }

    private static bool IsLinkTemplate(string? template) =>
        !string.IsNullOrWhiteSpace(template) &&
        template.Contains(PasswordLinks.TokenPlaceholder, StringComparison.Ordinal) &&
        Uri.TryCreate(template.Replace(PasswordLinks.TokenPlaceholder, "t", StringComparison.Ordinal), UriKind.Absolute, out var uri) &&
        uri.Scheme is "https" or "http";
}

public sealed class AdministratorMfaRequirement : IAuthorizationRequirement;

public sealed class AdministratorMfaHandler(IOptions<MfaOptions> options) : AuthorizationHandler<AdministratorMfaRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, AdministratorMfaRequirement requirement)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (!options.Value.RequiredForAdministrators ||
            context.User.FindAll(IdentityClaims.AuthenticationMethods).Any(c => c.Value == AuthenticationMethods.MultiFactor))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}
