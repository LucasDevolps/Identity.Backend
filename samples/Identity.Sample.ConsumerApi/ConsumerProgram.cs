using Identity.Sample.ConsumerApi.Resources;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Localization;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace Identity.Sample.ConsumerApi;

public static class ConsumerProgram
{
    private const string DemoContentSecurityPolicy =
        "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; " +
        "connect-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

    public static async Task Main(string[] args)
    {
        var app = Build(args);
        await app.RunAsync();
    }

    public static WebApplication Build(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        builder.Services.AddOptions<IdentityProviderSettings>()
            .BindConfiguration(IdentityProviderSettings.SectionName)
            .Validate(s => s.IsValid(), SampleMessages.SettingsIncomplete)
            .ValidateOnStart();

        builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer();
        builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
            .Configure<IOptions<IdentityProviderSettings>>((options, settings) =>
            {
                var identity = settings.Value;
                options.MetadataAddress = identity.MetadataAddress;
                options.RequireHttpsMetadata = identity.RequireHttpsMetadata;
                options.MapInboundClaims = false;
                options.RefreshOnIssuerKeyNotFound = true;
                options.AutomaticRefreshInterval = TimeSpan.FromMinutes(10);
                options.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = identity.Issuer,
                    ValidateAudience = true,
                    ValidAudience = identity.Audience,
                    ValidateLifetime = true,
                    RequireExpirationTime = true,
                    RequireSignedTokens = true,
                    ValidateIssuerSigningKey = true,
                    ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256, SecurityAlgorithms.RsaSha256],
                    ValidTypes = ["at+jwt"],
                    NameClaimType = "sub",
                    RoleClaimType = "role",
                    ClockSkew = TimeSpan.FromSeconds(30),
                };
            });
        builder.Services.AddAuthorization();
        builder.Services.AddRequestLocalization(options =>
        {
            string[] cultures = ["pt-BR", "en"];
            options.SetDefaultCulture(cultures[0]).AddSupportedCultures(cultures).AddSupportedUICultures(cultures);
            options.ApplyCurrentCultureToResponseHeaders = true;
            options.RequestCultureProviders = [new AcceptLanguageHeaderRequestCultureProvider()];
        });
        builder.Services.AddHttpClient<IdentitySessionClient>(client => client.Timeout = TimeSpan.FromSeconds(5));
        builder.Services.AddOptions<DemoSettings>().BindConfiguration(DemoSettings.SectionName);

        var app = builder.Build();
        app.UseRequestLocalization();
        app.Use((context, next) =>
        {
            var headers = context.Response.Headers;
            headers.ContentSecurityPolicy = DemoContentSecurityPolicy;
            headers.XContentTypeOptions = "nosniff";
            headers["Referrer-Policy"] = "no-referrer";
            return next(context);
        });
        app.UseDefaultFiles();
        app.UseStaticFiles();
        app.UseAuthentication();
        app.UseAuthorization();

        app.MapGet("/health/live", () => TypedResults.Ok(new { status = "ok" }));

        app.MapGet("/demo-config", Results<Ok<DemoConfiguration>, ProblemHttpResult> (IOptions<DemoSettings> demo) => demo.Value.IsConfigured()
            ? TypedResults.Ok(new DemoConfiguration(demo.Value.TurnstileSiteKey, demo.Value.TurnstileAction))
            : TypedResults.Problem(title: SampleMessages.DemoSettingsIncomplete, statusCode: StatusCodes.Status404NotFound));

        app.MapGet("/api/orders", (HttpContext http) => TypedResults.Ok(new
        {
            subject = http.User.FindFirst("sub")?.Value,
            validation = "local",
        })).RequireAuthorization();

        app.MapPost("/api/payments", (HttpContext http) => TypedResults.Ok(new
        {
            subject = http.User.FindFirst("sub")?.Value,
            validation = "local+session",
        })).RequireAuthorization().AddEndpointFilter<RequireActiveSessionFilter>();

        return app;
    }
}
