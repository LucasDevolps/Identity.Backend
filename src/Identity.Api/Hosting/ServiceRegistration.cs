using System.Net;
using System.Text.Json.Serialization;
using FluentValidation;
using Identity.Api.Endpoints;
using Identity.Api.Validation;
using Identity.Application;
using Identity.Application.Abstractions;
using Identity.Application.Localization;
using Identity.Infrastructure;
using Identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;

namespace Identity.Api.Hosting;

public static class ServiceRegistration
{
    public static WebApplicationBuilder AddIdentityApi(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        var services = builder.Services;
        services.AddSingleton(TimeProvider.System);
        services.AddHttpContextAccessor();
        services.AddOperatorLocale();
        services.AddScoped<IRequestContext, HttpRequestContext>();
        services.AddIdentityApplication();
        services.AddIdentityPersistence();
        services.AddIdentitySecurity(builder.Configuration);
        services.AddIdentityEmail(backgroundDispatch: true);
        services.AddIdentityRateLimiting();
        services.AddIdentityTurnstile();
        services.AddHostedService<StartupGuard>();
        services.AddSingleton<CleanupService>();
        services.AddHostedService(provider => provider.GetRequiredService<CleanupService>());

        services.AddValidatorsFromAssemblyContaining<LoginRequestValidator>(ServiceLifetime.Singleton, includeInternalTypes: false);
        LocalizationRegistration.AddRequestLocalization(services);
        OptionsRegistration.AddApplicationOptions(services);
        OptionsRegistration.AddApiOptions(services);

        services.ConfigureHttpJsonOptions(options =>
        {
            options.SerializerOptions.UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow;
            options.SerializerOptions.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
        });
        services.AddProblemDetails(options => options.CustomizeProblemDetails = ProblemDetailsLocalization.Apply);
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
                .WithHeaders("Content-Type", "Authorization", "X-CSRF-TOKEN", "Accept-Language")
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

        AuthenticationRegistration.AddAuthentication(services);
        TelemetryRegistration.AddTelemetry(builder);

        services.AddHealthChecks()
            .AddCheck("self", () => HealthCheckResult.Healthy(), tags: ["live"])
            .AddCheck<SqlServerHealthCheck>("sqlserver", tags: ["ready"])
            .AddCheck<RedisHealthCheck>("redis", tags: ["ready"]);
        return builder;
    }

    public static WebApplication UseIdentityApi(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        app.UseForwardedHeaders();
        app.UseRequestLocalization();
        app.UseMiddleware<Http.SecurityHeadersMiddleware>();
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
}
