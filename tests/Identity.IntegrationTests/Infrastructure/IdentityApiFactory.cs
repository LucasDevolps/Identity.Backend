using System.Security.Cryptography;
using System.Text;
using Identity.Application.Abstractions;
using Identity.Infrastructure.Turnstile;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;

namespace Identity.IntegrationTests.Infrastructure;

public sealed class IdentityApiFactory : WebApplicationFactory<Program>
{
    public const string Issuer = "https://identity.test";
    public const string Audience = "https://api.test";
    public const string AllowedOrigin = "https://app.test";
    public const string ServiceClientId = "orders-api";
    public const string ServiceClientSecret = "orders-api-test-secret";
    public const string DefaultRemoteIp = "192.0.2.10";
    public const string RemoteIpHeader = "X-Test-Remote-IP";

    public static readonly string SigningKeyPem = CreateSigningKey();

    public IdentityApiFactory(string connectionString, string? redisConnection = null)
    {
        ConnectionString = connectionString;
        Settings = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["ConnectionStrings:Identity"] = connectionString,
            ["ConnectionStrings:Redis"] = redisConnection ?? RedisFixture.Shared,
            ["Deployment:Id"] = "test",
            ["Jwt:Issuer"] = Issuer,
            ["Jwt:Audiences:0"] = Audience,
            ["Jwt:SigningKey:KeyId"] = "test-key-1",
            ["Jwt:SigningKey:PrivateKeyPem"] = SigningKeyPem,
            ["PasswordHashing:Iterations"] = "100000",
            ["PasswordReset:ResetLinkTemplate"] = "https://app.test/reset-password#token={token}",
            ["PasswordReset:ActivationLinkTemplate"] = "https://app.test/activate#token={token}",
            ["Smtp:Host"] = "smtp.test",
            ["Smtp:From"] = "no-reply@identity.test",
            ["Cors:AllowedOrigins:0"] = AllowedOrigin,
            ["ServiceClients:Clients:0:Id"] = ServiceClientId,
            ["ServiceClients:Clients:0:SecretSha256"] = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(ServiceClientSecret))),
            ["InternalEndpoints:RequiredHost"] = string.Empty,
            ["ReverseProxy:KnownProxies:0"] = "10.0.0.1",
            ["Turnstile:Enabled"] = "true",
            ["Turnstile:SecretKey"] = FakeSiteverify.Secret,
            ["Turnstile:ExpectedAction"] = FakeSiteverify.Action,
            ["Turnstile:ExpectedHostnames:0"] = FakeSiteverify.Hostname,
            ["Turnstile:TimeoutSeconds"] = "1",
            ["Logging:LogLevel:Default"] = "Information",
            ["Logging:LogLevel:Microsoft.EntityFrameworkCore"] = "Warning",
        };
        foreach (var policy in new[] { "login", "mfa", "refresh", "password-forgot", "password-reset", "password-change" })
        {
            Settings[$"RateLimiting:Policies:{policy}:PermitLimit"] = "100000";
            Settings[$"RateLimiting:Policies:{policy}:WindowSeconds"] = "60";
        }
    }

    public string ConnectionString { get; }

    public Dictionary<string, string?> Settings { get; }

    public FakeTimeProvider Clock { get; } = new(DateTimeOffset.UtcNow);

    public TestEmailSender Emails { get; } = new();

    public LogCapture Logs { get; } = new();

    public FakeSiteverify Siteverify { get; } = new();

    public IdentityApiFactory With(string key, string? value)
    {
        Settings[key] = value;
        return this;
    }

    public IdentityApiFactory Start()
    {
        _ = Server;
        return this;
    }

    public HttpClient CreateHttpsClient() => CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        HandleCookies = false,
        AllowAutoRedirect = false,
    });

    public AuthClient CreateAuthClient() => new(CreateHttpsClient());

    public TestUserBuilder User() => new(this);

    public async Task<T> WithScopeAsync<T>(Func<IServiceProvider, Task<T>> action)
    {
        using var scope = Services.CreateScope();
        return await action(scope.ServiceProvider);
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.ConfigureAppConfiguration((_, configuration) => configuration.AddInMemoryCollection(Settings));
        builder.ConfigureLogging(logging =>
        {
            logging.ClearProviders();
            logging.AddProvider(Logs);
        });
        builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<TimeProvider>(Clock);
            services.AddSingleton<IEmailSender>(Emails);
            services.AddSingleton<Microsoft.AspNetCore.Hosting.IStartupFilter>(new RemoteIpStartupFilter());
            services.AddHttpClient<ITurnstileVerifier, TurnstileVerifier>().ConfigurePrimaryHttpMessageHandler(() => Siteverify);
        });
    }

    private static string CreateSigningKey()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return key.ExportPkcs8PrivateKeyPem();
    }
}
