using System.Net;
using Identity.Domain.Users;
using Identity.Infrastructure.Persistence;
using Identity.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;

namespace Identity.IntegrationTests;

public sealed class LoginTests(SqlServerFixture sql)
{
    private Task<IdentityApiFactory> FactoryAsync() => sql.SharedFactoryAsync(nameof(LoginTests), f => f.With("Lockout:MaxFailedAttempts", "3"));

    [Fact]
    public async Task Valid_credentials_issue_access_token_and_hardened_refresh_cookie()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = factory.CreateAuthClient();

        var response = await client.LoginAsync(user.Email, user.Password);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await AuthClient.JsonAsync(response);
        Assert.Equal("authenticated", body.GetProperty("status").GetString());
        Assert.Equal("Bearer", body.GetProperty("tokenType").GetString());
        var cookie = AuthClient.SetCookie(response, AuthClient.RefreshCookieName)!.ToLowerInvariant();
        Assert.Contains("httponly", cookie);
        Assert.Contains("secure", cookie);
        Assert.Contains("samesite=strict", cookie);
        Assert.Contains("path=/", cookie);
        Assert.Contains("no-store", response.Headers.CacheControl!.ToString());
        Assert.False(body.TryGetProperty("refreshToken", out _));

        var jwt = new JsonWebToken(client.AccessToken);
        Assert.Equal(user.Id.ToString(), jwt.Subject);
        Assert.Equal(IdentityApiFactory.Issuer, jwt.Issuer);
        Assert.Contains(IdentityApiFactory.Audience, jwt.Audiences);
        Assert.Equal("at+jwt", jwt.Typ);
        Assert.Equal("ES256", jwt.Alg);
        Assert.Equal("test-key-1", jwt.Kid);
        Assert.True(jwt.TryGetClaim("sid", out _));
        Assert.False(jwt.TryGetClaim("email", out _));
        Assert.False(jwt.TryGetClaim("role", out _));
    }

    [Fact]
    public async Task Me_returns_current_identity_from_the_database()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = await Sessions.SignInAsync(factory, user);

        var me = await AuthClient.JsonAsync(await client.GetAsync("/api/auth/me"));

        Assert.Equal(user.Id.ToString(), me.GetProperty("id").GetString());
        Assert.Equal(user.Email, me.GetProperty("email").GetString());
        Assert.False(me.GetProperty("mfaEnabled").GetBoolean());
        Assert.False(me.TryGetProperty("passwordHash", out _));
    }

    [Fact]
    public async Task Me_without_token_is_unauthorized()
    {
        var factory = await FactoryAsync();
        var response = await factory.CreateAuthClient().GetAsync("/api/auth/me");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("Bearer", response.Headers.WwwAuthenticate.ToString());
    }

    [Fact]
    public async Task Wrong_password_and_unknown_account_get_identical_responses()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = factory.CreateAuthClient();

        var wrongPassword = await client.LoginAsync(user.Email, "not the right password");
        var unknown = await client.LoginAsync($"missing-{Guid.NewGuid():N}@example.com", "not the right password");

        Assert.Equal(HttpStatusCode.Unauthorized, wrongPassword.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);
        Assert.Equal(await AuthClient.ProblemShapeAsync(wrongPassword), await AuthClient.ProblemShapeAsync(unknown));
        Assert.Null(AuthClient.SetCookie(unknown, AuthClient.RefreshCookieName));
    }

    [Fact]
    public async Task Disabled_and_passwordless_accounts_get_the_generic_response()
    {
        var factory = await FactoryAsync();
        var disabled = await factory.User().Disabled().CreateAsync();
        var pending = await factory.User().WithoutPassword().CreateAsync();
        var client = factory.CreateAuthClient();

        var disabledResponse = await client.LoginAsync(disabled.Email, disabled.Password);
        var pendingResponse = await client.LoginAsync(pending.Email, TestUserBuilder.DefaultPassword);

        Assert.Equal(HttpStatusCode.Unauthorized, disabledResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, pendingResponse.StatusCode);
        Assert.Equal(await AuthClient.ProblemShapeAsync(disabledResponse), await AuthClient.ProblemShapeAsync(pendingResponse));
    }

    [Fact]
    public async Task Unknown_account_is_audited_without_user_state()
    {
        var factory = await FactoryAsync();
        var email = $"ghost-{Guid.NewGuid():N}@example.com";

        await factory.CreateAuthClient().LoginAsync(email, "whatever password");

        var audit = await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().AuditEvents
            .Where(e => e.Detail == "unknown-account").OrderByDescending(e => e.Id).FirstAsync());
        Assert.Equal("login", audit.EventType);
        Assert.Null(audit.UserId);
        Assert.False(await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().Users.AnyAsync(u => u.NormalizedEmail == email.ToUpperInvariant())));
    }

    [Fact]
    public async Task Missing_fields_are_rejected_with_400()
    {
        var factory = await FactoryAsync();
        var response = await factory.CreateAuthClient().PostWithCsrfAsync("/api/auth/login", new { email = "a@example.com" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Unknown_fields_are_rejected_with_400()
    {
        var factory = await FactoryAsync();
        var response = await factory.CreateAuthClient().PostWithCsrfAsync("/api/auth/login", new { email = "a@example.com", password = "x", role = "admin" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Login_without_csrf_token_is_rejected()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();

        var response = await factory.CreateAuthClient().PostWithoutCsrfAsync("/api/auth/login", new { email = user.Email, password = user.Password, turnstileToken = FakeSiteverify.Valid() });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("csrf_invalid", (await AuthClient.JsonAsync(response)).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Csrf_token_from_another_cookie_is_rejected()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = factory.CreateAuthClient();
        var (cookie, _) = await client.CsrfAsync();
        var (_, otherToken) = await client.CsrfAsync();

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/auth/login") { Content = JsonContent.Create(new { email = user.Email, password = user.Password, turnstileToken = FakeSiteverify.Valid() }) };
        request.Headers.Add("Cookie", cookie);
        request.Headers.Add("X-CSRF-TOKEN", otherToken);
        var response = await client.Http.SendAsync(request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Lockout_blocks_correct_password_without_revealing_it_and_expires()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = factory.CreateAuthClient();
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync(user.Email, "wrong password value")).StatusCode);
        }

        var blocked = await client.LoginAsync(user.Email, user.Password);
        Assert.Equal(HttpStatusCode.Unauthorized, blocked.StatusCode);
        Assert.False(blocked.Headers.Contains("Retry-After"));

        factory.Clock.Advance(TimeSpan.FromMinutes(16));
        Assert.Equal(HttpStatusCode.OK, (await client.LoginAsync(user.Email, user.Password)).StatusCode);
        var stored = await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().Users.AsNoTracking().SingleAsync(u => u.Id == user.Id));
        Assert.Equal(0, stored.FailedLoginCount);
        Assert.True(await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().AuditEvents.AnyAsync(e => e.UserId == user.Id && e.EventType == "lockout")));
    }

    [Fact]
    public async Task Parallel_failures_are_counted_atomically_and_stop_at_the_lockout()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();

        await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => factory.CreateAuthClient().LoginAsync(user.Email, "wrong password value")));

        var stored = await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().Users.AsNoTracking().SingleAsync(u => u.Id == user.Id));
        Assert.Equal(3, stored.FailedLoginCount);
        Assert.True(stored.IsLockedOut(factory.Clock.GetUtcNow()));
    }

    [Fact]
    public async Task Login_rehashes_passwords_stored_with_weaker_parameters()
    {
        var factory = await FactoryAsync();
        var weak = new PasswordHasher<User>(Options.Create(new PasswordHasherOptions { IterationCount = 10_000 })).HashPassword(null!, TestUserBuilder.DefaultPassword);
        var user = await factory.User().WithPasswordHash(weak).CreateAsync();

        Assert.Equal(HttpStatusCode.OK, (await factory.CreateAuthClient().LoginAsync(user.Email, TestUserBuilder.DefaultPassword)).StatusCode);

        var stored = await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().Users.AsNoTracking().SingleAsync(u => u.Id == user.Id));
        Assert.NotEqual(weak, stored.PasswordHash);
        Assert.Equal(PasswordVerificationResult.Success,
            new PasswordHasher<User>(Options.Create(new PasswordHasherOptions { IterationCount = 100_000 })).VerifyHashedPassword(null!, stored.PasswordHash!, TestUserBuilder.DefaultPassword));
    }

    [Fact]
    public async Task Successful_login_is_audited_with_session_and_ip()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        await Sessions.SignInAsync(factory, user);

        var audit = await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().AuditEvents
            .SingleAsync(e => e.UserId == user.Id && e.EventType == "login" && e.Outcome == "success"));
        Assert.NotNull(audit.SessionId);
        Assert.Equal(IdentityApiFactory.DefaultRemoteIp, audit.IpAddress);
    }
}
