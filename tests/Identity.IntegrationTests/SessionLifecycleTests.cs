using System.Net;
using Identity.Domain.Sessions;
using Identity.Infrastructure.Persistence;
using Identity.IntegrationTests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

public sealed class SessionLifecycleTests(SqlServerFixture sql)
{
    private Task<IdentityApiFactory> FactoryAsync() => sql.SharedFactoryAsync(nameof(SessionLifecycleTests));

    [Fact]
    public async Task Refresh_rotates_the_cookie_and_issues_a_new_access_token()
    {
        var factory = await FactoryAsync();
        var client = await Sessions.SignInAsync(factory, await factory.User().CreateAsync());
        var firstRefresh = client.RefreshToken;
        var firstAccess = client.AccessToken;

        var response = await client.RefreshAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.NotEqual(firstRefresh, client.RefreshToken);
        Assert.NotEqual(firstAccess, client.AccessToken);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/auth/me")).StatusCode);
    }

    [Fact]
    public async Task Lost_response_retry_within_grace_keeps_the_session()
    {
        var factory = await FactoryAsync();
        var client = await Sessions.SignInAsync(factory, await factory.User().CreateAsync());
        var original = client.RefreshToken;
        await client.RefreshAsync();

        client.RefreshToken = original;
        factory.Clock.Advance(TimeSpan.FromSeconds(5));
        var retry = await client.RefreshAsync();

        Assert.Equal(HttpStatusCode.OK, retry.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.RefreshAsync()).StatusCode);
    }

    [Fact]
    public async Task Reuse_after_grace_revokes_the_whole_session()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = await Sessions.SignInAsync(factory, user);
        var stolen = client.RefreshToken;
        await client.RefreshAsync();
        var legitimate = client.RefreshToken;

        factory.Clock.Advance(TimeSpan.FromSeconds(30));
        client.RefreshToken = stolen;
        var reuse = await client.RefreshAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, reuse.StatusCode);
        Assert.Contains("expires=Thu, 01 Jan 1970", AuthClient.SetCookie(reuse, AuthClient.RefreshCookieName), StringComparison.OrdinalIgnoreCase);
        client.RefreshToken = legitimate;
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.RefreshAsync()).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/auth/me")).StatusCode);
        var session = await LatestSessionAsync(factory, user.Id);
        Assert.Equal(RevocationReasons.RefreshTokenReuse, session.RevocationReason);
        Assert.True(await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().AuditEvents.AnyAsync(e => e.UserId == user.Id && e.Outcome == "reuse_detected")));
    }

    [Fact]
    public async Task Parallel_refreshes_with_the_same_token_all_succeed_and_advance_one_generation()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = await Sessions.SignInAsync(factory, user);
        var token = client.RefreshToken;

        var responses = await Task.WhenAll(Enumerable.Range(0, 8).Select(async _ =>
        {
            var parallel = factory.CreateAuthClient();
            parallel.RefreshToken = token;
            return await parallel.RefreshAsync();
        }));

        Assert.All(responses, r => Assert.Equal(HttpStatusCode.OK, r.StatusCode));
        var session = await LatestSessionAsync(factory, user.Id);
        Assert.Null(session.RevokedAt);
        Assert.Equal(2, session.CurrentGeneration);
        var tokens = await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().RefreshTokens.Where(t => t.SessionId == session.Id).ToListAsync());
        Assert.Equal(9, tokens.Count);
        Assert.Equal(8, tokens.Count(t => t.Generation == 2));
    }

    [Fact]
    public async Task Concurrent_refresh_and_logout_always_end_revoked()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = await Sessions.SignInAsync(factory, user);
        var token = client.RefreshToken;
        var refresher = factory.CreateAuthClient();
        refresher.RefreshToken = token;

        await Task.WhenAll(refresher.RefreshAsync(), client.LogoutAsync());

        var session = await LatestSessionAsync(factory, user.Id);
        Assert.NotNull(session.RevokedAt);
        if (refresher.RefreshToken is not null && refresher.RefreshToken != token)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await refresher.RefreshAsync()).StatusCode);
        }
    }

    [Fact]
    public async Task Idle_timeout_requires_a_new_login()
    {
        var factory = await FactoryAsync();
        var client = await Sessions.SignInAsync(factory, await factory.User().CreateAsync());

        factory.Clock.Advance(TimeSpan.FromMinutes(721));

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.RefreshAsync()).StatusCode);
    }

    [Fact]
    public async Task Absolute_lifetime_requires_a_new_login_even_with_activity()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("absolute"))
            .With("Session:IdleTimeoutMinutes", "30")
            .With("Session:AbsoluteLifetimeMinutes", "60");
        var client = await Sessions.SignInAsync(factory, await factory.User().CreateAsync());
        factory.Clock.Advance(TimeSpan.FromMinutes(25));
        Assert.Equal(HttpStatusCode.OK, (await client.RefreshAsync()).StatusCode);
        factory.Clock.Advance(TimeSpan.FromMinutes(25));
        Assert.Equal(HttpStatusCode.OK, (await client.RefreshAsync()).StatusCode);

        factory.Clock.Advance(TimeSpan.FromMinutes(11));

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.RefreshAsync()).StatusCode);
    }

    [Fact]
    public async Task Refresh_without_cookie_or_with_garbage_is_unauthorized()
    {
        var factory = await FactoryAsync();
        var client = factory.CreateAuthClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.RefreshAsync()).StatusCode);

        client.RefreshToken = "%%%not-a-token%%%";
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.RefreshAsync()).StatusCode);

        client.RefreshToken = Identity.Application.Security.OpaqueToken.Create().Value;
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.RefreshAsync()).StatusCode);
    }

    [Fact]
    public async Task Refresh_requires_csrf()
    {
        var factory = await FactoryAsync();
        var client = await Sessions.SignInAsync(factory, await factory.User().CreateAsync());

        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostWithoutCsrfAsync("/api/auth/refresh")).StatusCode);
    }

    [Fact]
    public async Task Logout_revokes_the_current_session_and_its_access_token()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = await Sessions.SignInAsync(factory, user);
        var access = client.AccessToken;

        var logout = await client.LogoutAsync();

        Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
        Assert.Null(client.RefreshToken);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/auth/me", access)).StatusCode);
        Assert.Equal(RevocationReasons.Logout, (await LatestSessionAsync(factory, user.Id)).RevocationReason);
        Assert.Equal(HttpStatusCode.NoContent, (await factory.CreateAuthClient().LogoutAsync()).StatusCode);
    }

    [Fact]
    public async Task Logout_all_revokes_every_session_of_the_user()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var laptop = await Sessions.SignInAsync(factory, user);
        var phone = await Sessions.SignInAsync(factory, user);

        Assert.Equal(HttpStatusCode.NoContent, (await laptop.PostJsonAsync("/api/auth/logout-all")).StatusCode);

        Assert.Equal(HttpStatusCode.Unauthorized, (await phone.GetAsync("/api/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await phone.RefreshAsync()).StatusCode);
        var sessions = await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().Sessions.Where(x => x.UserId == user.Id).ToListAsync());
        Assert.All(sessions, x => Assert.Equal(RevocationReasons.LogoutAll, x.RevocationReason));
    }

    [Fact]
    public async Task Session_stores_the_user_agent_for_administrators()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = factory.CreateAuthClient();
        client.Http.DefaultRequestHeaders.UserAgent.ParseAdd("IdentityTests/1.0");

        await client.LoginAsync(user.Email, user.Password);

        Assert.Equal("IdentityTests/1.0", (await LatestSessionAsync(factory, user.Id)).UserAgent);
    }

    [Fact]
    public async Task Cleanup_removes_sessions_and_tokens_past_retention()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("cleanup")).Start();
        var user = await factory.User().CreateAsync();
        await Sessions.SignInAsync(factory, user);
        await factory.CreateAuthClient().PostJsonAsync("/api/auth/password/forgot", new { email = user.Email });
        await factory.Emails.WaitForAsync(user.Email, "redefinição");

        factory.Clock.Advance(TimeSpan.FromDays(9));
        await factory.Services.GetRequiredService<CleanupService>().RunOnceAsync(CancellationToken.None);

        Assert.False(await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().PasswordResetTokens.AnyAsync()));
        Assert.False(await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().Sessions.AnyAsync(x => x.UserId == user.Id)));
        Assert.False(await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().RefreshTokens.AnyAsync()));
    }

    private static Task<Session> LatestSessionAsync(IdentityApiFactory factory, Guid userId) =>
        factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().Sessions.AsNoTracking()
            .Where(x => x.UserId == userId).OrderByDescending(x => x.CreatedAt).FirstAsync());
}
