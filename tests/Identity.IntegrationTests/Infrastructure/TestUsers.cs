using System.Net;
using Identity.Application.Abstractions;
using Identity.Application.Security;
using Identity.Domain.Users;
using Identity.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests.Infrastructure;

public sealed record TestUser(Guid Id, string Email, string Password, byte[]? TotpSecret, IReadOnlyList<string> RecoveryCodes)
{
    public string TotpCode(DateTimeOffset now) => Totp.Compute(TotpSecret!, Totp.TimeStepAt(now));
}

public sealed class TestUserBuilder(IdentityApiFactory factory)
{
    public const string DefaultPassword = "Correct horse battery 42";

    private string _email = $"user-{Guid.NewGuid():N}@example.com";
    private string _displayName = "Test User";
    private string? _password = DefaultPassword;
    private bool _administrator;
    private bool _disabled;
    private bool _mfa;
    private string? _hashOverride;

    public TestUserBuilder WithEmail(string email)
    {
        _email = email;
        return this;
    }

    public TestUserBuilder WithPassword(string password)
    {
        _password = password;
        return this;
    }

    public TestUserBuilder WithPasswordHash(string hash)
    {
        _hashOverride = hash;
        return this;
    }

    public TestUserBuilder WithoutPassword()
    {
        _password = null;
        return this;
    }

    public TestUserBuilder Administrator()
    {
        _administrator = true;
        _displayName = "Administrator";
        return this;
    }

    public TestUserBuilder Disabled()
    {
        _disabled = true;
        return this;
    }

    public TestUserBuilder WithMfa()
    {
        _mfa = true;
        return this;
    }

    public Task<TestUser> CreateAsync() => factory.WithScopeAsync(async services =>
    {
        var db = services.GetRequiredService<IdentityDbContext>();
        var hashing = services.GetRequiredService<IPasswordHashing>();
        var now = factory.Clock.GetUtcNow();
        var user = Identity.Domain.Users.User.Create(EmailAddress.Create(_email), _displayName, _administrator, now);
        if (_hashOverride is not null)
        {
            user.SetPassword(_hashOverride, now);
        }
        else if (_password is not null)
        {
            user.SetPassword(hashing.Hash(_password), now);
        }

        byte[]? secret = null;
        IReadOnlyList<string> codes = [];
        if (_mfa)
        {
            secret = Totp.GenerateSecret();
            user.StartTotpEnrollment(services.GetRequiredService<ISecretProtector>().Protect(secret));
            var generated = RecoveryCodes.Generate(user.Id, now);
            user.ConfirmTotpEnrollment(0, generated.Codes, now);
            codes = generated.PlainCodes;
        }

        if (_disabled)
        {
            user.Disable(now);
        }

        db.Users.Add(user);
        await db.SaveChangesAsync();
        return new TestUser(user.Id, _email, _password ?? string.Empty, secret, codes);
    });
}

public static class Sessions
{
    public static async Task<AuthClient> SignInAsync(IdentityApiFactory factory, TestUser user)
    {
        var client = factory.CreateAuthClient();
        var login = await client.LoginAsync(user.Email, user.Password);
        if (user.TotpSecret is null)
        {
            Assert.Equal(HttpStatusCode.OK, login.StatusCode);
            return client;
        }

        var challenge = await AuthClient.JsonAsync(login);
        Assert.Equal("mfa_required", challenge.GetProperty("status").GetString());
        var verify = await client.PostWithCsrfAsync("/api/auth/login/mfa", new
        {
            mfaToken = challenge.GetProperty("mfaToken").GetString(),
            code = user.TotpCode(factory.Clock.GetUtcNow()),
        });
        Assert.Equal(HttpStatusCode.OK, verify.StatusCode);
        factory.Clock.Advance(TimeSpan.FromSeconds(31));
        return client;
    }

    public static async Task<AuthClient> AdministratorAsync(IdentityApiFactory factory) =>
        await SignInAsync(factory, await factory.User().Administrator().WithMfa().CreateAsync());
}
