using System.Net;
using System.Net.Http.Headers;
using Identity.Domain.Sessions;
using Identity.Domain.Users;
using Identity.Infrastructure.Security;
using Identity.IntegrationTests.Infrastructure;
using Identity.Sample.ConsumerApi;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Identity.IntegrationTests;

public sealed class ConsumerApiTests(SqlServerFixture sql)
{
    [Fact]
    public async Task Valid_token_is_accepted_locally_and_by_the_sensitive_endpoint()
    {
        var (identity, consumer) = await HostsAsync();
        var session = await Sessions.SignInAsync(identity, await identity.User().CreateAsync());

        Assert.Equal(HttpStatusCode.OK, (await CallAsync(consumer, HttpMethod.Get, "/api/orders", session.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await CallAsync(consumer, HttpMethod.Post, "/api/payments", session.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task Revoked_session_is_still_accepted_locally_but_refused_for_sensitive_operations()
    {
        var (identity, consumer) = await HostsAsync();
        var session = await Sessions.SignInAsync(identity, await identity.User().CreateAsync());

        await session.PostJsonAsync("/api/auth/logout-all");

        Assert.Equal(HttpStatusCode.OK, (await CallAsync(consumer, HttpMethod.Get, "/api/orders", session.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await CallAsync(consumer, HttpMethod.Post, "/api/payments", session.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task Token_for_another_audience_is_rejected()
    {
        var (identity, consumer) = await HostsAsync();
        var token = Forge(identity, options => options.Audiences = ["https://other-api.test"]);

        Assert.Equal(HttpStatusCode.Unauthorized, (await CallAsync(consumer, HttpMethod.Get, "/api/orders", token)).StatusCode);
    }

    [Fact]
    public async Task Token_from_another_issuer_is_rejected()
    {
        var (identity, consumer) = await HostsAsync();
        var token = Forge(identity, options => options.Issuer = "https://impostor.test");

        Assert.Equal(HttpStatusCode.Unauthorized, (await CallAsync(consumer, HttpMethod.Get, "/api/orders", token)).StatusCode);
    }

    [Fact]
    public async Task Token_signed_with_an_unpublished_key_is_rejected()
    {
        var (identity, consumer) = await HostsAsync();
        var token = Forge(identity, options =>
        {
            using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
            options.SigningKey = new SigningKeyOptions { KeyId = "test-key-1", PrivateKeyPem = key.ExportPkcs8PrivateKeyPem() };
        });

        Assert.Equal(HttpStatusCode.Unauthorized, (await CallAsync(consumer, HttpMethod.Get, "/api/orders", token)).StatusCode);
    }

    [Fact]
    public async Task Expired_and_missing_tokens_are_rejected()
    {
        var (identity, consumer) = await HostsAsync();
        var expired = Forge(identity, _ => { }, DateTimeOffset.UtcNow.AddHours(-2));

        Assert.Equal(HttpStatusCode.Unauthorized, (await CallAsync(consumer, HttpMethod.Get, "/api/orders", expired)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await CallAsync(consumer, HttpMethod.Get, "/api/orders", null)).StatusCode);
    }

    [Fact]
    public async Task Sensitive_endpoint_fails_closed_when_identity_is_unreachable()
    {
        var (identity, _) = await HostsAsync();
        await using var consumer = Consumer(identity, () => new UnreachableHandler());
        var session = await Sessions.SignInAsync(identity, await identity.User().CreateAsync());

        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await CallAsync(consumer, HttpMethod.Post, "/api/payments", session.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task Demo_login_page_is_served_with_a_turnstile_aware_policy()
    {
        var (identity, _) = await HostsAsync();
        await using var consumer = Consumer(identity, () => identity.Server.CreateHandler(), ("Demo:TurnstileSiteKey", "1x00000000000000000000AA"));
        var http = consumer.CreateClient();

        using var page = await http.GetAsync(new Uri("/", UriKind.Relative));
        var html = await page.Content.ReadAsStringAsync();
        var script = await http.GetStringAsync(new Uri("/login.js", UriKind.Relative));
        var config = await http.GetFromJsonAsync<System.Text.Json.JsonElement>(new Uri("/demo-config", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit", html, StringComparison.Ordinal);
        Assert.Contains("frame-src https://challenges.cloudflare.com", page.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.Contains("turnstileToken", script, StringComparison.Ordinal);
        Assert.Equal("1x00000000000000000000AA", config.GetProperty("turnstileSiteKey").GetString());
        Assert.Equal("login", config.GetProperty("turnstileAction").GetString());
    }

    [Fact]
    public async Task Demo_configuration_is_absent_until_a_sitekey_is_set()
    {
        var (_, consumer) = await HostsAsync();
        var http = consumer.CreateClient();
        http.DefaultRequestHeaders.AcceptLanguage.ParseAdd("en");

        using var response = await http.GetAsync(new Uri("/demo-config", UriKind.Relative));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("The sample login page needs Demo:TurnstileSiteKey.", (await response.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>()).GetProperty("title").GetString());
    }

    [Fact]
    public async Task Consumer_rejects_incomplete_configuration()
    {
        await using var factory = new WebApplicationFactory<ConsumerApiMarker>();
        Assert.ThrowsAny<Exception>(() => factory.Server);
    }

    private async Task<(IdentityApiFactory Identity, WebApplicationFactory<ConsumerApiMarker> Consumer)> HostsAsync()
    {
        var identity = await sql.SharedFactoryAsync(nameof(ConsumerApiTests));
        var now = DateTimeOffset.UtcNow;
        if (identity.Clock.GetUtcNow() < now)
        {
            identity.Clock.SetUtcNow(now);
        }

        return (identity, Consumer(identity, () => identity.Server.CreateHandler()));
    }

    private static WebApplicationFactory<ConsumerApiMarker> Consumer(IdentityApiFactory identity, Func<HttpMessageHandler> sessionHandler, params (string Key, string Value)[] extra) =>
        new WebApplicationFactory<ConsumerApiMarker>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, configuration) => configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["IdentityProvider:MetadataAddress"] = "http://identity.internal/.well-known/identity-configuration",
                ["IdentityProvider:RequireHttpsMetadata"] = "false",
                ["IdentityProvider:Issuer"] = IdentityApiFactory.Issuer,
                ["IdentityProvider:Audience"] = IdentityApiFactory.Audience,
                ["IdentityProvider:SessionValidationUrl"] = "http://identity.internal/internal/sessions/validate",
                ["IdentityProvider:ClientId"] = IdentityApiFactory.ServiceClientId,
                ["IdentityProvider:ClientSecret"] = IdentityApiFactory.ServiceClientSecret,
            }.Concat(extra.Select(e => new KeyValuePair<string, string?>(e.Key, e.Value)))));
            builder.ConfigureTestServices(services =>
            {
                services.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, options => options.BackchannelHttpHandler = identity.Server.CreateHandler());
                services.AddHttpClient<IdentitySessionClient>().ConfigurePrimaryHttpMessageHandler(sessionHandler);
            });
        });

    private static string Forge(IdentityApiFactory identity, Action<JwtOptions> change, DateTimeOffset? issuedAt = null)
    {
        var options = identity.Services.GetRequiredService<IOptions<JwtOptions>>().Value;
        var forged = new JwtOptions
        {
            Issuer = options.Issuer,
            Audiences = [.. options.Audiences],
            AccessTokenMinutes = options.AccessTokenMinutes,
            SigningKey = options.SigningKey,
        };
        change(forged);
        var now = issuedAt ?? DateTimeOffset.UtcNow;
        var user = User.Create(EmailAddress.Create("forged@example.com"), "Forged", false, now);
        var (session, _) = Session.Start(user, new byte[32], ["pwd"], null, SessionPolicy.Create(TimeSpan.FromHours(1), TimeSpan.FromHours(1), TimeSpan.Zero), now);
        return new JwtAccessTokenIssuer(SigningKeyStore.Load(forged), Options.Create(forged)).Issue(user, session, now).Token;
    }

    private static async Task<HttpResponseMessage> CallAsync(WebApplicationFactory<ConsumerApiMarker> consumer, HttpMethod method, string path, string? token)
    {
        using var request = new HttpRequestMessage(method, path);
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return await consumer.CreateClient().SendAsync(request);
    }
}
