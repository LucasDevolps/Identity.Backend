using System.Net;
using Identity.Domain.Sessions;
using Identity.Infrastructure.Persistence;
using Identity.IntegrationTests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

public sealed class PasswordTests(SqlServerFixture sql)
{
    private const string NewPassword = "A brand new passphrase 2027";

    private Task<IdentityApiFactory> FactoryAsync() => sql.SharedFactoryAsync(nameof(PasswordTests));

    [Fact]
    public async Task Change_password_revokes_every_session_and_notifies_the_owner()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = await Sessions.SignInAsync(factory, user);
        var other = await Sessions.SignInAsync(factory, user);

        var response = await client.PostJsonAsync("/api/auth/password/change", new { currentPassword = user.Password, newPassword = NewPassword });

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Contains("expires=Thu, 01 Jan 1970", AuthClient.SetCookie(response, AuthClient.RefreshCookieName), StringComparison.OrdinalIgnoreCase);
        Assert.Equal(HttpStatusCode.Unauthorized, (await other.GetAsync("/api/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await factory.CreateAuthClient().LoginAsync(user.Email, user.Password)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await factory.CreateAuthClient().LoginAsync(user.Email, NewPassword)).StatusCode);
        await factory.Emails.WaitForAsync(user.Email, "senha alterada");
    }

    [Fact]
    public async Task Change_password_with_wrong_current_password_is_rejected_without_logout()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = await Sessions.SignInAsync(factory, user);

        var response = await client.PostJsonAsync("/api/auth/password/change", new { currentPassword = "wrong current password", newPassword = NewPassword });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_credentials", (await AuthClient.JsonAsync(response)).GetProperty("code").GetString());
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/auth/me")).StatusCode);
    }

    [Fact]
    public async Task Change_password_enforces_the_policy()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = await Sessions.SignInAsync(factory, user);

        var response = await client.PostJsonAsync("/api/auth/password/change", new { currentPassword = user.Password, newPassword = "short" });
        var same = await client.PostJsonAsync("/api/auth/password/change", new { currentPassword = user.Password, newPassword = user.Password });

        var body = await AuthClient.JsonAsync(response);
        Assert.Equal("password_policy", body.GetProperty("code").GetString());
        Assert.Contains("password_too_short", body.GetProperty("errors").EnumerateArray().Select(e => e.GetString()));
        Assert.Contains("password_unchanged", (await AuthClient.JsonAsync(same)).GetProperty("errors").EnumerateArray().Select(e => e.GetString()));
    }

    [Fact]
    public async Task Change_password_requires_authentication()
    {
        var factory = await FactoryAsync();
        var response = await factory.CreateAuthClient().PostJsonAsync("/api/auth/password/change", new { currentPassword = "a", newPassword = "b" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Forgot_password_answers_the_same_for_known_and_unknown_accounts()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = factory.CreateAuthClient();
        var unknownEmail = $"nobody-{Guid.NewGuid():N}@example.com";

        var known = await client.PostJsonAsync("/api/auth/password/forgot", new { email = user.Email });
        var unknown = await client.PostJsonAsync("/api/auth/password/forgot", new { email = unknownEmail });

        Assert.Equal(HttpStatusCode.Accepted, known.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, unknown.StatusCode);
        Assert.Equal(await known.Content.ReadAsStringAsync(), await unknown.Content.ReadAsStringAsync());
        var message = await factory.Emails.WaitForAsync(user.Email, "redefinição");
        Assert.StartsWith("https://app.test/reset-password#token=", message.TextBody.Split('\n').First(l => l.StartsWith("https://", StringComparison.Ordinal)));
        Assert.DoesNotContain(factory.Emails.Messages, m => m.To == unknownEmail);
    }

    [Fact]
    public async Task Reset_with_emailed_token_changes_password_revokes_sessions_and_is_single_use()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var session = await Sessions.SignInAsync(factory, user);
        var client = factory.CreateAuthClient();
        await client.PostJsonAsync("/api/auth/password/forgot", new { email = user.Email });
        var token = TestEmailSender.TokenFrom(await factory.Emails.WaitForAsync(user.Email, "redefinição"));

        var reset = await client.PostJsonAsync("/api/auth/password/reset", new { token, newPassword = NewPassword });
        var replay = await client.PostJsonAsync("/api/auth/password/reset", new { token, newPassword = "Yet another passphrase 99" });

        Assert.Equal(HttpStatusCode.NoContent, reset.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await session.GetAsync("/api/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await factory.CreateAuthClient().LoginAsync(user.Email, NewPassword)).StatusCode);
        var stored = await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().PasswordResetTokens.AsNoTracking().SingleAsync(t => t.UserId == user.Id));
        Assert.NotNull(stored.ConsumedAt);
        Assert.Equal(32, stored.TokenHash.Length);
        Assert.True(await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().Sessions
            .AnyAsync(x => x.UserId == user.Id && x.RevocationReason == RevocationReasons.PasswordReset)));
    }

    [Fact]
    public async Task Reset_token_expires()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = factory.CreateAuthClient();
        await client.PostJsonAsync("/api/auth/password/forgot", new { email = user.Email });
        var token = TestEmailSender.TokenFrom(await factory.Emails.WaitForAsync(user.Email, "redefinição"));

        factory.Clock.Advance(TimeSpan.FromMinutes(16));
        var response = await client.PostJsonAsync("/api/auth/password/reset", new { token, newPassword = NewPassword });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_token", (await AuthClient.JsonAsync(response)).GetProperty("code").GetString());
    }

    [Fact]
    public async Task New_request_invalidates_the_previous_token()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = factory.CreateAuthClient();
        await client.PostJsonAsync("/api/auth/password/forgot", new { email = user.Email });
        var first = TestEmailSender.TokenFrom(await factory.Emails.WaitForAsync(user.Email, "redefinição"));
        await client.PostJsonAsync("/api/auth/password/forgot", new { email = user.Email });
        var second = TestEmailSender.TokenFrom(await factory.Emails.WaitForAsync(user.Email, "redefinição", skip: 1));

        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostJsonAsync("/api/auth/password/reset", new { token = first, newPassword = NewPassword })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostJsonAsync("/api/auth/password/reset", new { token = second, newPassword = NewPassword })).StatusCode);
    }

    [Fact]
    public async Task Policy_violation_does_not_consume_the_token()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = factory.CreateAuthClient();
        await client.PostJsonAsync("/api/auth/password/forgot", new { email = user.Email });
        var token = TestEmailSender.TokenFrom(await factory.Emails.WaitForAsync(user.Email, "redefinição"));

        var weak = await client.PostJsonAsync("/api/auth/password/reset", new { token, newPassword = "password1234" });
        var strong = await client.PostJsonAsync("/api/auth/password/reset", new { token, newPassword = NewPassword });

        Assert.Equal("password_policy", (await AuthClient.JsonAsync(weak)).GetProperty("code").GetString());
        Assert.Equal(HttpStatusCode.NoContent, strong.StatusCode);
    }

    [Fact]
    public async Task Tampered_or_malformed_tokens_are_rejected_generically()
    {
        var factory = await FactoryAsync();
        var client = factory.CreateAuthClient();

        var random = await client.PostJsonAsync("/api/auth/password/reset", new { token = Identity.Application.Security.OpaqueToken.Create().Value, newPassword = NewPassword });
        var malformed = await client.PostJsonAsync("/api/auth/password/reset", new { token = "abc", newPassword = NewPassword });
        var missing = await client.PostJsonAsync("/api/auth/password/reset", new { newPassword = NewPassword });

        Assert.Equal(HttpStatusCode.BadRequest, random.StatusCode);
        Assert.Equal(await AuthClient.ProblemShapeAsync(random), await AuthClient.ProblemShapeAsync(malformed));
        Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
    }

    [Fact]
    public async Task Forgot_password_for_disabled_account_sends_nothing()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().Disabled().CreateAsync();

        var response = await factory.CreateAuthClient().PostJsonAsync("/api/auth/password/forgot", new { email = user.Email });

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        await Task.Delay(200);
        Assert.DoesNotContain(factory.Emails.Messages, m => m.To == user.Email);
    }

    [Fact]
    public async Task Forgot_password_with_invalid_payload_is_rejected()
    {
        var factory = await FactoryAsync();
        Assert.Equal(HttpStatusCode.BadRequest, (await factory.CreateAuthClient().PostJsonAsync("/api/auth/password/forgot", new { })).StatusCode);
    }
}
