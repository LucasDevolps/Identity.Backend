using System.Diagnostics;
using System.Net;
using Identity.Infrastructure.Persistence;
using Identity.IntegrationTests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

public sealed class TurnstileTests(SqlServerFixture sql)
{
    [Fact]
    public async Task Valid_token_is_checked_with_siteverify_before_the_credentials()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("tsvalid"));
        var user = await factory.User().CreateAsync();
        var client = factory.CreateAuthClient();
        client.RemoteIp = "198.51.100.23";
        var token = FakeSiteverify.Valid();

        var response = await client.LoginAsync(user.Email, user.Password, token);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var call = Assert.Single(factory.Siteverify.Calls);
        Assert.Equal("https://challenges.cloudflare.com/turnstile/v0/siteverify", call.Url.ToString());
        Assert.Equal("application/x-www-form-urlencoded", call.ContentType);
        Assert.Equal(FakeSiteverify.Secret, call.Secret);
        Assert.Equal(token, call.Response);
        Assert.Equal("198.51.100.23", call.RemoteIp);
        Assert.True(Guid.TryParse(call.IdempotencyKey, out _));
    }

    [Fact]
    public async Task Missing_token_is_a_validation_error_and_never_reaches_cloudflare_or_the_credentials()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("tsmissing"));
        var user = await factory.User().CreateAsync();

        var response = await factory.CreateAuthClient().PostWithCsrfAsync("/api/auth/login", new { email = user.Email, password = user.Password });

        var problem = await AuthClient.JsonAsync(response);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_request", problem.GetProperty("code").GetString());
        Assert.Equal(["turnstileToken"], problem.GetProperty("errors").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal("required", problem.GetProperty("fieldErrors")[0].GetProperty("code").GetString());
        Assert.Empty(factory.Siteverify.Calls);
        Assert.Equal(0, await LoginAuditCountAsync(factory));
    }

    [Fact]
    public async Task Rejected_token_blocks_even_the_correct_password_without_counting_a_failure()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("tsrejected"));
        var user = await factory.User().CreateAsync();
        var client = factory.CreateAuthClient();

        var response = await client.LoginAsync(user.Email, user.Password, FakeSiteverify.Token("rejected"));

        Assert.Equal("400|A verificação anti-robô falhou. Refaça o desafio e tente novamente.|turnstile_failed", await AuthClient.ProblemShapeAsync(response));
        Assert.Null(AuthClient.SetCookie(response, AuthClient.RefreshCookieName));
        Assert.Equal(0, await LoginAuditCountAsync(factory));
        var failures = await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().Users.Where(u => u.Id == user.Id).Select(u => u.FailedLoginCount).SingleAsync());
        Assert.Equal(0, failures);
    }

    [Fact]
    public async Task Expired_reused_and_mismatched_tokens_are_challenge_failures()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("tsfailures"));
        var user = await factory.User().CreateAsync();
        var reused = FakeSiteverify.Valid();
        Assert.Equal(HttpStatusCode.OK, (await factory.CreateAuthClient().LoginAsync(user.Email, user.Password, reused)).StatusCode);

        foreach (var token in new[] { FakeSiteverify.Token("expired"), reused, FakeSiteverify.Token("wrong-host"), FakeSiteverify.Token("wrong-action") })
        {
            var response = await factory.CreateAuthClient().LoginAsync(user.Email, user.Password, token);

            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Equal("turnstile_failed", (await AuthClient.JsonAsync(response)).GetProperty("code").GetString());
        }

        Assert.Contains(factory.Logs.Entries, e => e.Contains("timeout-or-duplicate", StringComparison.Ordinal));
        Assert.Contains(factory.Logs.Entries, e => e.Contains("replayed", StringComparison.Ordinal));
        Assert.Contains(factory.Logs.Entries, e => e.Contains("hostname-mismatch", StringComparison.Ordinal));
        Assert.Contains(factory.Logs.Entries, e => e.Contains("action-mismatch", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Concurrent_logins_with_the_same_token_let_only_one_through()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("tsrace"));
        var user = await factory.User().CreateAsync();
        var token = FakeSiteverify.Valid();

        var responses = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => factory.CreateAuthClient().LoginAsync(user.Email, user.Password, token)));

        Assert.Equal(1, responses.Count(r => r.StatusCode == HttpStatusCode.OK));
        Assert.Equal(5, responses.Count(r => r.StatusCode == HttpStatusCode.BadRequest));
    }

    [Fact]
    public async Task Provider_failures_keep_the_login_blocked_with_503()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("tsunavailable"));
        var user = await factory.User().CreateAsync();

        foreach (var behavior in new[] { "provider-error", "http-500", "garbage", "network", "slow" })
        {
            var client = factory.CreateAuthClient();
            client.AcceptLanguage = "en";
            var watch = Stopwatch.StartNew();

            var response = await client.LoginAsync(user.Email, user.Password, FakeSiteverify.Token(behavior));

            Assert.Equal("503|The anti-bot verification could not be completed right now. Try again shortly.|turnstile_unavailable", await AuthClient.ProblemShapeAsync(response));
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), $"{behavior} took {watch.Elapsed}");
            Assert.Null(AuthClient.SetCookie(response, AuthClient.RefreshCookieName));
        }

        Assert.Contains(factory.Logs.Entries, e => e.Contains("(timeout)", StringComparison.Ordinal));
        Assert.Contains(factory.Logs.Entries, e => e.Contains("(internal-error)", StringComparison.Ordinal));
        Assert.Equal(0, await LoginAuditCountAsync(factory));
    }

    [Fact]
    public async Task Wrong_secret_is_a_provider_failure_not_a_challenge_failure()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("tssecret")).With("Turnstile:SecretKey", "revoked-secret");
        var user = await factory.User().CreateAsync();

        var response = await factory.CreateAuthClient().LoginAsync(user.Email, user.Password);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("turnstile_unavailable", (await AuthClient.JsonAsync(response)).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Rate_limit_is_applied_before_calling_cloudflare()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("tsratelimit"))
            .With("Deployment:Id", $"ts-{Guid.NewGuid():N}"[..20])
            .With("RateLimiting:Policies:login:PermitLimit", "2");
        var client = factory.CreateAuthClient();

        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 4; i++)
        {
            statuses.Add((await client.LoginAsync("x@example.com", "x")).StatusCode);
        }

        Assert.Equal([HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized, HttpStatusCode.TooManyRequests, HttpStatusCode.TooManyRequests], statuses);
        Assert.Equal(2, factory.Siteverify.Calls.Count);
    }

    [Fact]
    public async Task Mfa_step_does_not_ask_for_a_new_challenge()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("tsmfa"));
        var user = await factory.User().WithMfa().CreateAsync();

        var session = await Sessions.SignInAsync(factory, user);

        Assert.Single(factory.Siteverify.Calls);
        Assert.Equal(HttpStatusCode.OK, (await session.GetAsync("/api/auth/me")).StatusCode);
    }

    [Fact]
    public async Task Disabled_turnstile_accepts_the_previous_contract()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("tsdisabled")).With("Turnstile:Enabled", "false");
        var user = await factory.User().CreateAsync();

        var response = await factory.CreateAuthClient().PostWithCsrfAsync("/api/auth/login", new { email = user.Email, password = user.Password });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Empty(factory.Siteverify.Calls);
    }

    [Fact]
    public async Task Secret_and_tokens_never_reach_the_logs()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("tslogs"))
            .With("Logging:LogLevel:Default", "Trace")
            .With("Logging:LogLevel:Microsoft.EntityFrameworkCore", "Trace");
        var user = await factory.User().CreateAsync();
        var tokens = new[] { FakeSiteverify.Valid(), FakeSiteverify.Token("rejected"), FakeSiteverify.Token("provider-error") };

        foreach (var token in tokens)
        {
            await factory.CreateAuthClient().LoginAsync(user.Email, user.Password, token);
        }

        Assert.NotEmpty(factory.Logs.Entries);
        Assert.DoesNotContain(factory.Logs.Entries, e => e.Contains(FakeSiteverify.Secret, StringComparison.Ordinal));
        foreach (var token in tokens)
        {
            Assert.DoesNotContain(factory.Logs.Entries, e => e.Contains(token.Split('.')[1], StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task Turnstile_misconfiguration_prevents_startup()
    {
        var connection = await sql.CreateDatabaseAsync("tsconfig");
        foreach (var (key, value) in new[]
        {
            ("Turnstile:SecretKey", ""),
            ("Turnstile:SiteverifyUrl", "not-a-url"),
            ("Turnstile:TimeoutSeconds", "0"),
            ("ConnectionStrings:Redis", ""),
        })
        {
            await using var factory = new IdentityApiFactory(connection).With(key, value).With("RateLimiting:Enabled", "false");
            Assert.ThrowsAny<Exception>(() => factory.Start());
        }
    }

    private static Task<int> LoginAuditCountAsync(IdentityApiFactory factory) =>
        factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().AuditEvents.CountAsync(e => e.EventType == "login"));
}
