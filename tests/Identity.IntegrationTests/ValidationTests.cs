using System.Net;
using System.Text.Json;
using Identity.Infrastructure.Persistence;
using Identity.IntegrationTests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

public sealed class ValidationTests(SqlServerFixture sql)
{
    [Fact]
    public async Task Invalid_login_is_rejected_before_credentials_are_checked()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("validationlogin"));
        var user = await factory.User().CreateAsync();
        var client = factory.CreateAuthClient();

        var response = await client.PostWithCsrfAsync("/api/auth/login", new { email = user.Email, password = "", turnstileToken = FakeSiteverify.Valid() });

        var problem = await AuthClient.JsonAsync(response);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_request", problem.GetProperty("code").GetString());
        Assert.Equal(["password"], problem.GetProperty("errors").EnumerateArray().Select(e => e.GetString()));
        var audit = await factory.WithScopeAsync(services => services.GetRequiredService<IdentityDbContext>().AuditEvents.CountAsync(e => e.EventType == "login"));
        var failures = await factory.WithScopeAsync(services => services.GetRequiredService<IdentityDbContext>().Users.Where(u => u.Id == user.Id).Select(u => u.FailedLoginCount).SingleAsync());
        Assert.Equal(0, audit);
        Assert.Equal(0, failures);
    }

    [Fact]
    public async Task Mfa_verification_with_both_factors_returns_the_validation_contract()
    {
        var factory = await sql.SharedFactoryAsync("validation");

        var response = await factory.CreateAuthClient().PostWithCsrfAsync("/api/auth/login/mfa", new { mfaToken = "token", code = "123456", recoveryCode = "ABCD-EFGH-IJKL-MNOP" });

        var problem = await AuthClient.JsonAsync(response);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(["code", "recoveryCode"], problem.GetProperty("errors").EnumerateArray().Select(e => e.GetString()));
        Assert.All(problem.GetProperty("fieldErrors").EnumerateArray(), e => Assert.Equal("exactly_one_required", e.GetProperty("code").GetString()));
    }

    [Fact]
    public async Task Administrator_creating_a_user_gets_field_errors_for_bad_email_and_display_name()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("validationadmin"));
        var admin = await Sessions.AdministratorAsync(factory);
        admin.AcceptLanguage = "en";

        var response = await admin.PostJsonAsync("/api/admin/users", new { email = "not-an-email", displayName = new string('x', 101), isAdministrator = false });

        var problem = await AuthClient.JsonAsync(response);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_request", problem.GetProperty("code").GetString());
        Assert.Equal("invalid_email", Field(problem, "email").GetProperty("code").GetString());
        Assert.Equal("The 'email' field must contain a valid e-mail address.", Field(problem, "email").GetProperty("message").GetString());
        Assert.Equal("too_long", Field(problem, "displayName").GetProperty("code").GetString());
        var users = await factory.WithScopeAsync(services => services.GetRequiredService<IdentityDbContext>().Users.CountAsync());
        Assert.Equal(1, users);
    }

    [Fact]
    public async Task Password_policy_errors_keep_their_codes_and_gain_localized_messages()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("validationpolicy"));
        var session = await Sessions.SignInAsync(factory, await factory.User().CreateAsync());
        session.AcceptLanguage = "en";

        var response = await session.PostJsonAsync("/api/auth/password/change", new { currentPassword = TestUserBuilder.DefaultPassword, newPassword = "short" });

        var problem = await AuthClient.JsonAsync(response);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("password_policy", problem.GetProperty("code").GetString());
        Assert.Contains("password_too_short", problem.GetProperty("errors").EnumerateArray().Select(e => e.GetString()));
        var tooShort = problem.GetProperty("fieldErrors").EnumerateArray().Single(e => e.GetProperty("code").GetString() == "password_too_short");
        Assert.Equal("newPassword", tooShort.GetProperty("field").GetString());
        Assert.Equal("The password must have at least 12 characters.", tooShort.GetProperty("message").GetString());
    }

    private static JsonElement Field(JsonElement problem, string field) =>
        problem.GetProperty("fieldErrors").EnumerateArray().Single(e => e.GetProperty("field").GetString() == field);
}
