using System.Net;
using Identity.Api.Cli;
using Identity.Domain.Sessions;
using Identity.Infrastructure.Persistence;
using Identity.IntegrationTests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

public sealed class AdministrationTests(SqlServerFixture sql)
{
    private Task<IdentityApiFactory> FactoryAsync() => sql.SharedFactoryAsync(nameof(AdministrationTests));

    [Fact]
    public async Task Administrator_creates_user_who_activates_by_email_link()
    {
        var factory = await FactoryAsync();
        var admin = await Sessions.AdministratorAsync(factory);
        var email = $"new-{Guid.NewGuid():N}@example.com";

        var created = await admin.PostJsonAsync("/api/admin/users", new { email, displayName = "Nova Pessoa", isAdministrator = false });

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var id = (await AuthClient.JsonAsync(created)).GetProperty("id").GetString();
        Assert.Equal($"/api/admin/users/{id}", created.Headers.Location!.ToString());
        var activation = await factory.Emails.WaitForAsync(email, "ative");
        Assert.Contains("https://app.test/activate#token=", activation.TextBody, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Unauthorized, (await factory.CreateAuthClient().LoginAsync(email, TestUserBuilder.DefaultPassword)).StatusCode);

        var activate = await factory.CreateAuthClient().PostJsonAsync("/api/auth/password/reset", new { token = TestEmailSender.TokenFrom(activation), newPassword = TestUserBuilder.DefaultPassword });

        Assert.Equal(HttpStatusCode.NoContent, activate.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await factory.CreateAuthClient().LoginAsync(email, TestUserBuilder.DefaultPassword)).StatusCode);
    }

    [Fact]
    public async Task Creating_a_duplicate_or_invalid_user_fails()
    {
        var factory = await FactoryAsync();
        var admin = await Sessions.AdministratorAsync(factory);
        var existing = await factory.User().CreateAsync();

        var duplicate = await admin.PostJsonAsync("/api/admin/users", new { email = existing.Email.ToUpperInvariant(), displayName = "Dup", isAdministrator = false });
        var invalid = await admin.PostJsonAsync("/api/admin/users", new { email = "invalid", displayName = "X", isAdministrator = false });
        var longName = await admin.PostJsonAsync("/api/admin/users", new { email = $"x-{Guid.NewGuid():N}@example.com", displayName = new string('n', 150), isAdministrator = false });

        Assert.Equal(HttpStatusCode.Conflict, duplicate.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, longName.StatusCode);
    }

    [Fact]
    public async Task Regular_users_cannot_use_the_administration_api()
    {
        var factory = await FactoryAsync();
        var client = await Sessions.SignInAsync(factory, await factory.User().CreateAsync());

        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/admin/users")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostJsonAsync("/api/admin/users", new { email = "a@example.com", displayName = "A", isAdministrator = true })).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await factory.CreateAuthClient().GetAsync("/api/admin/users")).StatusCode);
    }

    [Fact]
    public async Task Disabling_a_user_revokes_sessions_and_blocks_login_until_enabled()
    {
        var factory = await FactoryAsync();
        var admin = await Sessions.AdministratorAsync(factory);
        var user = await factory.User().CreateAsync();
        var victim = await Sessions.SignInAsync(factory, user);

        var disable = await admin.PostJsonAsync($"/api/admin/users/{user.Id}/disable");

        Assert.Equal(HttpStatusCode.NoContent, disable.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await victim.GetAsync("/api/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await victim.RefreshAsync()).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await factory.CreateAuthClient().LoginAsync(user.Email, user.Password)).StatusCode);
        var sessions = await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().Sessions.Where(x => x.UserId == user.Id).ToListAsync());
        Assert.All(sessions, x => Assert.Equal(RevocationReasons.UserDisabled, x.RevocationReason));

        Assert.Equal(HttpStatusCode.NoContent, (await admin.PostJsonAsync($"/api/admin/users/{user.Id}/enable")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await factory.CreateAuthClient().LoginAsync(user.Email, user.Password)).StatusCode);
    }

    [Fact]
    public async Task Administrator_cannot_disable_themselves_and_unknown_users_return_404()
    {
        var factory = await FactoryAsync();
        var admin = await factory.User().Administrator().WithMfa().CreateAsync();
        var client = await Sessions.SignInAsync(factory, admin);

        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostJsonAsync($"/api/admin/users/{admin.Id}/disable")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.PostJsonAsync($"/api/admin/users/{Guid.NewGuid()}/disable")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.PostJsonAsync($"/api/admin/users/{Guid.NewGuid()}/enable")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.PostJsonAsync($"/api/admin/users/{Guid.NewGuid()}/sessions/revoke")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync($"/api/admin/users/{Guid.NewGuid()}")).StatusCode);
    }

    [Fact]
    public async Task Two_administrators_disabling_each_other_leave_one_active()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("admins")).Start();
        var first = await factory.User().Administrator().WithMfa().CreateAsync();
        var second = await factory.User().Administrator().WithMfa().CreateAsync();
        var firstClient = await Sessions.SignInAsync(factory, first);
        var secondClient = await Sessions.SignInAsync(factory, second);

        var results = await Task.WhenAll(
            firstClient.PostJsonAsync($"/api/admin/users/{second.Id}/disable"),
            secondClient.PostJsonAsync($"/api/admin/users/{first.Id}/disable"));

        Assert.Single(results, r => r.StatusCode == HttpStatusCode.NoContent);
        Assert.Contains(results, r => r.StatusCode is HttpStatusCode.Conflict or HttpStatusCode.Unauthorized);
        var activeAdmins = await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().Users.CountAsync(u => u.IsAdministrator && u.Status == Identity.Domain.Users.UserStatus.Active));
        Assert.Equal(1, activeAdmins);
    }

    [Fact]
    public async Task Administrator_lists_and_inspects_users_with_active_sessions()
    {
        var factory = await FactoryAsync();
        var admin = await Sessions.AdministratorAsync(factory);
        var user = await factory.User().CreateAsync();
        await Sessions.SignInAsync(factory, user);

        var list = await AuthClient.JsonAsync(await admin.GetAsync($"/api/admin/users?search={Uri.EscapeDataString(user.Email)}&pageSize=500"));
        var details = await AuthClient.JsonAsync(await admin.GetAsync($"/api/admin/users/{user.Id}"));

        Assert.Equal(1, list.GetProperty("total").GetInt32());
        Assert.Equal(100, list.GetProperty("pageSize").GetInt32());
        Assert.Equal(user.Email, list.GetProperty("items")[0].GetProperty("email").GetString());
        Assert.Equal(1, details.GetProperty("activeSessions").GetArrayLength());
        Assert.True(details.GetProperty("hasPassword").GetBoolean());
        Assert.True((await AuthClient.JsonAsync(await admin.GetAsync("/api/admin/users"))).GetProperty("total").GetInt32() >= 2);
    }

    [Fact]
    public async Task Administrator_revokes_all_sessions_of_a_user()
    {
        var factory = await FactoryAsync();
        var admin = await Sessions.AdministratorAsync(factory);
        var user = await factory.User().CreateAsync();
        var victim = await Sessions.SignInAsync(factory, user);

        Assert.Equal(HttpStatusCode.NoContent, (await admin.PostJsonAsync($"/api/admin/users/{user.Id}/sessions/revoke")).StatusCode);

        Assert.Equal(HttpStatusCode.Unauthorized, (await victim.GetAsync("/api/auth/me")).StatusCode);
        Assert.True(await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().AuditEvents
            .AnyAsync(e => e.UserId == user.Id && e.EventType == "sessions.revoked" && e.ActorUserId != null)));
    }

    [Fact]
    public async Task Administrator_token_without_mfa_is_refused_only_when_mfa_is_required()
    {
        var connection = await sql.CreateDatabaseAsync("adminmfa");
        await using var relaxed = new IdentityApiFactory(connection).With("Mfa:RequiredForAdministrators", "false");
        await using var strict = new IdentityApiFactory(connection);
        var admin = await relaxed.User().Administrator().CreateAsync();
        var client = await Sessions.SignInAsync(relaxed, admin);

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/admin/users")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await strict.CreateAuthClient().GetAsync("/api/admin/users", client.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task Bootstrap_creates_the_first_administrator_without_a_password_only_once()
    {
        var connection = await sql.CreateDatabaseAsync("bootstrap");
        var output = new StringWriter();
        string[] args =
        [
            CommandLine.BootstrapAdmin, "--email", "root@example.com", "--display-name", "Root", "--print-link",
            $"--ConnectionStrings:Identity={connection}", "--Deployment:Id=test",
            "--PasswordReset:ResetLinkTemplate=https://app.test/reset#token={token}",
            "--PasswordReset:ActivationLinkTemplate=https://app.test/activate#token={token}",
        ];

        var first = await CommandLine.RunAsync(args, output, CancellationToken.None);
        var second = await CommandLine.RunAsync(args, new StringWriter(), CancellationToken.None);

        Assert.Equal(0, first);
        Assert.Equal(3, second);
        var link = output.ToString().Split('\n').Single(l => l.StartsWith("https://app.test/activate#token=", StringComparison.Ordinal)).Trim();
        await using var factory = new IdentityApiFactory(connection);
        var reset = await factory.CreateAuthClient().PostJsonAsync("/api/auth/password/reset", new
        {
            token = Uri.UnescapeDataString(link[(link.IndexOf('=', StringComparison.Ordinal) + 1)..]),
            newPassword = TestUserBuilder.DefaultPassword,
        });
        Assert.Equal(HttpStatusCode.NoContent, reset.StatusCode);
        var login = await AuthClient.JsonAsync(await factory.CreateAuthClient().LoginAsync("root@example.com", TestUserBuilder.DefaultPassword));
        Assert.Equal("mfa_enrollment_required", login.GetProperty("status").GetString());
    }

    [Fact]
    public async Task Bootstrap_validates_arguments_and_reports_email_failures()
    {
        var connection = await sql.CreateDatabaseAsync("bootstrapmail");

        var missingEmail = await CommandLine.RunAsync([CommandLine.BootstrapAdmin], new StringWriter(), CancellationToken.None);
        var output = new StringWriter();
        var noSmtp = await CommandLine.RunAsync(
            [CommandLine.BootstrapAdmin, "--email", "ops@example.com", $"--ConnectionStrings:Identity={connection}", "--PasswordReset:ResetLinkTemplate=https://app.test/r#token={token}"],
            output,
            CancellationToken.None);
        var invalid = await CommandLine.RunAsync(
            [CommandLine.BootstrapAdmin, "--email", "not-an-email", $"--ConnectionStrings:Identity={await sql.CreateDatabaseAsync("bootstrapinvalid")}", "--PasswordReset:ResetLinkTemplate=https://app.test/r#token={token}"],
            new StringWriter(),
            CancellationToken.None);

        Assert.Equal(2, missingEmail);
        Assert.Equal(4, noSmtp);
        Assert.Contains("Não foi possível enviar o e-mail de ativação", output.ToString(), StringComparison.Ordinal);
        Assert.Equal(3, invalid);
    }

    [Fact]
    public async Task Bootstrap_writes_operator_messages_in_the_configured_culture_and_rejects_unknown_email_cultures()
    {
        var connection = await sql.CreateDatabaseAsync("bootstrapculture");
        var unsupported = new StringWriter();
        var english = new StringWriter();

        var refused = await CommandLine.RunAsync(
            [CommandLine.BootstrapAdmin, "--email", "ops@example.com", "--culture", "fr", $"--ConnectionStrings:Identity={connection}"],
            unsupported,
            CancellationToken.None);
        var created = await CommandLine.RunAsync(
            [CommandLine.BootstrapAdmin, "--email", "ops@example.com", "--culture", "en", "--print-link", "--Localization:DefaultCulture=en", $"--ConnectionStrings:Identity={connection}", "--PasswordReset:ResetLinkTemplate=https://app.test/r#token={token}"],
            english,
            CancellationToken.None);

        Assert.Equal(2, refused);
        Assert.Contains("Cultura não suportada: fr", unsupported.ToString(), StringComparison.Ordinal);
        Assert.Equal(0, created);
        Assert.Contains("created without a password", english.ToString(), StringComparison.Ordinal);
    }
}
