using System.Net;
using System.Net.Http.Headers;
using System.Text;
using DotNet.Testcontainers.Builders;
using Identity.Api.Cli;
using Identity.Application.Abstractions;
using Identity.Infrastructure.Email;
using Identity.Infrastructure.Persistence;
using Identity.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Identity.IntegrationTests;

public sealed class PlatformTests(SqlServerFixture sql)
{
    private Task<IdentityApiFactory> FactoryAsync() => sql.SharedFactoryAsync(nameof(PlatformTests), f => f.With("OpenApi:Enabled", "true"));

    [Fact]
    public async Task Health_endpoints_report_liveness_and_readiness()
    {
        var client = (await FactoryAsync()).CreateAuthClient();

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health/live")).StatusCode);
        var ready = await client.GetAsync("/health/ready");
        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Equal("Healthy", await ready.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Security_headers_and_no_store_are_sent_even_on_errors()
    {
        var client = (await FactoryAsync()).CreateAuthClient();

        var unauthorized = await client.GetAsync("/api/auth/me");
        var csrf = await client.Http.GetAsync("/api/auth/csrf");

        foreach (var response in new[] { unauthorized, csrf })
        {
            Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
            Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
            Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
            Assert.Contains("default-src 'none'", response.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
            Assert.Contains("no-store", response.Headers.CacheControl!.ToString(), StringComparison.Ordinal);
        }

        Assert.False(csrf.Headers.Contains("Strict-Transport-Security"));
    }

    [Fact]
    public async Task Hsts_is_sent_for_https_requests_on_public_hosts()
    {
        var http = (await FactoryAsync()).CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://auth.example.com") });

        var response = await http.GetAsync(new Uri("/health/live", UriKind.Relative));

        Assert.Equal("max-age=31536000", response.Headers.GetValues("Strict-Transport-Security").Single());
    }

    [Fact]
    public async Task Jwks_publishes_only_public_key_material_with_cache_headers()
    {
        var client = (await FactoryAsync()).CreateAuthClient();

        var response = await client.GetAsync("/.well-known/jwks.json");
        var key = (await AuthClient.JsonAsync(response)).GetProperty("keys")[0];
        var configuration = await AuthClient.JsonAsync(await client.GetAsync("/.well-known/identity-configuration"));

        Assert.Equal("public, max-age=300", response.Headers.CacheControl!.ToString());
        Assert.Equal("test-key-1", key.GetProperty("kid").GetString());
        Assert.Equal("ES256", key.GetProperty("alg").GetString());
        Assert.Equal("sig", key.GetProperty("use").GetString());
        Assert.False(key.TryGetProperty("d", out _));
        Assert.Equal(IdentityApiFactory.Issuer, configuration.GetProperty("issuer").GetString());
        Assert.Equal("https://localhost/.well-known/jwks.json", configuration.GetProperty("jwks_uri").GetString());
    }

    [Fact]
    public async Task Cors_allows_only_configured_origins_with_credentials()
    {
        var http = (await FactoryAsync()).CreateHttpsClient();

        var allowed = await PreflightAsync(http, IdentityApiFactory.AllowedOrigin);
        var denied = await PreflightAsync(http, "https://evil.example.com");

        Assert.Equal(IdentityApiFactory.AllowedOrigin, allowed.Headers.GetValues("Access-Control-Allow-Origin").Single());
        Assert.Equal("true", allowed.Headers.GetValues("Access-Control-Allow-Credentials").Single());
        Assert.False(denied.Headers.Contains("Access-Control-Allow-Origin"));
    }

    [Fact]
    public async Task Service_clients_can_confirm_session_state()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var session = await Sessions.SignInAsync(factory, user);
        var http = factory.CreateHttpsClient();

        var active = await ValidateAsync(http, session.AccessToken!, IdentityApiFactory.ServiceClientSecret);
        await session.LogoutAsync();
        var revoked = await ValidateAsync(http, session.AccessToken!, IdentityApiFactory.ServiceClientSecret);
        var garbage = await ValidateAsync(http, "garbage", IdentityApiFactory.ServiceClientSecret);
        var wrongSecret = await ValidateAsync(http, session.AccessToken!, "wrong-secret");
        using var anonymous = await http.PostAsJsonAsync(new Uri("/internal/sessions/validate", UriKind.Relative), new { accessToken = session.AccessToken });
        using var userToken = new HttpRequestMessage(HttpMethod.Post, "/internal/sessions/validate") { Content = JsonContent.Create(new { accessToken = session.AccessToken }) };
        userToken.Headers.Authorization = new AuthenticationHeaderValue("Bearer", session.AccessToken);

        var activeBody = await AuthClient.JsonAsync(active);
        Assert.True(activeBody.GetProperty("active").GetBoolean());
        Assert.Equal(user.Id.ToString(), activeBody.GetProperty("sub").GetString());
        Assert.False((await AuthClient.JsonAsync(revoked)).GetProperty("active").GetBoolean());
        Assert.False((await AuthClient.JsonAsync(garbage)).GetProperty("active").GetBoolean());
        Assert.Equal(HttpStatusCode.Unauthorized, wrongSecret.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await http.SendAsync(userToken)).StatusCode);
    }

    [Fact]
    public async Task Malformed_service_credentials_are_rejected()
    {
        var http = (await FactoryAsync()).CreateHttpsClient();
        foreach (var value in new[] { "!!!notbase64", Convert.ToBase64String(Encoding.UTF8.GetBytes("no-separator")), Convert.ToBase64String(Encoding.UTF8.GetBytes("unknown:secret")) })
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/internal/sessions/validate") { Content = JsonContent.Create(new { accessToken = "x" }) };
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", value);
            Assert.Equal(HttpStatusCode.Unauthorized, (await http.SendAsync(request)).StatusCode);
        }
    }

    [Fact]
    public async Task Internal_endpoints_can_be_restricted_to_the_internal_port()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("internalhost")).With("InternalEndpoints:RequiredHost", "*:8081");
        var response = await ValidateAsync(factory.CreateHttpsClient(), "x", IdentityApiFactory.ServiceClientSecret);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Replicas_share_data_protection_keys_but_deployments_do_not()
    {
        var connection = await sql.CreateDatabaseAsync("dataprotection");
        await using var first = new IdentityApiFactory(connection);
        await using var second = new IdentityApiFactory(connection);
        await using var otherDeployment = new IdentityApiFactory(connection).With("Deployment:Id", "other-client");
        var user = await first.User().CreateAsync();
        var (cookie, token) = await first.CreateAuthClient().CsrfAsync();

        var onSecond = await LoginWithCsrfAsync(second.CreateHttpsClient(), cookie, token, user);
        var onOther = await LoginWithCsrfAsync(otherDeployment.CreateHttpsClient(), cookie, token, user);

        Assert.Equal(HttpStatusCode.OK, onSecond.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, onOther.StatusCode);
        Assert.True(await first.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().DataProtectionKeys.AnyAsync()));
    }

    [Fact]
    public async Task Forwarded_for_is_honored_only_from_trusted_proxies()
    {
        var factory = await FactoryAsync();
        var trustedUser = await factory.User().CreateAsync();
        var spoofUser = await factory.User().CreateAsync();
        var trusted = factory.CreateAuthClient();
        trusted.RemoteIp = "10.0.0.1";
        trusted.ForwardedFor = "203.0.113.9";
        var spoofed = factory.CreateAuthClient();
        spoofed.RemoteIp = "198.51.100.7";
        spoofed.ForwardedFor = "203.0.113.9";

        await trusted.LoginAsync(trustedUser.Email, trustedUser.Password);
        await spoofed.LoginAsync(spoofUser.Email, spoofUser.Password);

        Assert.Equal("203.0.113.9", await LoginIpAsync(factory, trustedUser.Id));
        Assert.Equal("198.51.100.7", await LoginIpAsync(factory, spoofUser.Id));
    }

    [Fact]
    public async Task OpenApi_document_is_served_only_when_enabled()
    {
        Assert.Equal(HttpStatusCode.OK, (await (await FactoryAsync()).CreateAuthClient().GetAsync("/openapi/v1.json")).StatusCode);
        await using var disabled = new IdentityApiFactory(await sql.CreateDatabaseAsync("openapi"));
        Assert.Equal(HttpStatusCode.NotFound, (await disabled.CreateAuthClient().GetAsync("/openapi/v1.json")).StatusCode);
    }

    [Fact]
    public async Task Invalid_configuration_prevents_startup()
    {
        var connection = await sql.CreateDatabaseAsync("config");
        foreach (var (key, value) in new[]
        {
            ("Cors:AllowedOrigins:0", "https://*.example.com"),
            ("Cookies:Path", "/api"),
            ("Cookies:SameSite", "None"),
            ("Jwt:Issuer", "relative"),
            ("PasswordReset:ResetLinkTemplate", "https://app.test/reset"),
            ("Deployment:Id", "Invalid Id"),
            ("ReverseProxy:KnownProxies:0", "not-an-ip"),
            ("ServiceClients:Clients:0:SecretSha256", "short"),
            ("Session:IdleTimeoutMinutes", "0"),
            ("Mfa:MaxAttempts", "0"),
            ("PasswordPolicy:MinLength", "4"),
            ("PasswordHashing:Iterations", "1000"),
            ("Smtp:Host", ""),
            ("RateLimiting:Policies:login:PermitLimit", "0"),
            ("DataProtection:RequireCertificate", "true"),
        })
        {
            await using var factory = new IdentityApiFactory(connection).With(key, value);
            Assert.ThrowsAny<Exception>(() => factory.Start());
        }
    }

    [Fact]
    public async Task Production_requires_redis_turnstile_and_a_partition_key()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("production"))
            .With("ConnectionStrings:Redis", string.Empty)
            .With("Turnstile:Enabled", "false");
        var production = factory.WithWebHostBuilder(builder => builder.UseEnvironment("Production"));

        var exception = Assert.ThrowsAny<Exception>(() => production.Server).ToString();
        Assert.Contains("ConnectionStrings:Redis", exception, StringComparison.Ordinal);
        Assert.Contains("RateLimiting:PartitionKey", exception, StringComparison.Ordinal);
        Assert.Contains("Turnstile:Enabled", exception, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Health_probe_command_reports_reachability()
    {
        var contentRoot = Directory.CreateTempSubdirectory("health-probe").FullName;
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = contentRoot, EnvironmentName = "Testing" });
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var app = builder.Build();
        app.MapGet("/health/ready", () => "Healthy");
        await app.StartAsync();
        var url = app.Urls.First() + "/health/ready";

        var healthy = await HealthProbeCommand.RunAsync(Config(("HealthProbe:Url", url)), new StringWriter(), CancellationToken.None);
        var unreachable = await HealthProbeCommand.RunAsync(Config(("HealthProbe:Url", "http://127.0.0.1:1/health/ready")), new StringWriter(), CancellationToken.None);
        var notFound = await HealthProbeCommand.RunAsync(Config(("HealthProbe:Url", app.Urls.First() + "/missing")), new StringWriter(), CancellationToken.None);

        Assert.Equal(0, healthy);
        Assert.Equal(1, unreachable);
        Assert.Equal(1, notFound);
    }

    [Fact]
    public async Task Smtp_sender_delivers_to_a_real_smtp_server()
    {
        await using var mailpit = new ContainerBuilder("axllent/mailpit:v1.27")
            .WithPortBinding(1025, true)
            .WithPortBinding(8025, true)
            .WithEnvironment("MP_SMTP_AUTH_ACCEPT_ANY", "1")
            .WithEnvironment("MP_SMTP_AUTH_ALLOW_INSECURE", "1")
            .WithWaitStrategy(Wait.ForUnixContainer().UntilHttpRequestIsSucceeded(r => r.ForPort(8025).ForPath("/api/v1/info")))
            .Build();
        await mailpit.StartAsync();
        var sender = new SmtpEmailSender(Options.Create(new SmtpOptions
        {
            Host = mailpit.Hostname,
            Port = mailpit.GetMappedPublicPort(1025),
            EnableSsl = false,
            From = "no-reply@identity.test",
            UserName = "user",
            Password = "pass",
        }));

        await sender.SendAsync(new EmailMessage("ana@example.com", "Teste de entrega", "corpo", "pt-BR"), CancellationToken.None);

        using var http = new HttpClient();
        var messages = await http.GetFromJsonAsync<System.Text.Json.JsonElement>(new Uri($"http://{mailpit.Hostname}:{mailpit.GetMappedPublicPort(8025)}/api/v1/messages"));
        Assert.Equal(1, messages.GetProperty("total").GetInt32());
        Assert.Equal("Teste de entrega", messages.GetProperty("messages")[0].GetProperty("Subject").GetString());
    }

    private static IConfiguration Config(params (string Key, string Value)[] values) =>
        new ConfigurationBuilder().AddInMemoryCollection(values.ToDictionary(v => v.Key, v => (string?)v.Value)).Build();

    private static async Task<HttpResponseMessage> PreflightAsync(HttpClient http, string origin)
    {
        using var request = new HttpRequestMessage(HttpMethod.Options, "/api/auth/login");
        request.Headers.Add("Origin", origin);
        request.Headers.Add("Access-Control-Request-Method", "POST");
        request.Headers.Add("Access-Control-Request-Headers", "content-type,x-csrf-token");
        return await http.SendAsync(request);
    }

    private static async Task<HttpResponseMessage> ValidateAsync(HttpClient http, string accessToken, string secret)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/internal/sessions/validate") { Content = JsonContent.Create(new { accessToken }) };
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{IdentityApiFactory.ServiceClientId}:{secret}")));
        var response = await http.SendAsync(request);
        await response.Content.LoadIntoBufferAsync();
        return response;
    }

    private static async Task<HttpResponseMessage> LoginWithCsrfAsync(HttpClient http, string cookie, string token, TestUser user)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/auth/login") { Content = JsonContent.Create(new { email = user.Email, password = user.Password, turnstileToken = FakeSiteverify.Valid() }) };
        request.Headers.Add("Cookie", cookie);
        request.Headers.Add("X-CSRF-TOKEN", token);
        return await http.SendAsync(request);
    }

    private static Task<string?> LoginIpAsync(IdentityApiFactory factory, Guid userId) =>
        factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().AuditEvents
            .Where(e => e.UserId == userId && e.EventType == "login").Select(e => e.IpAddress).FirstAsync());
}
