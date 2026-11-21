using System.Net;

namespace Identity.IntegrationTests.Infrastructure;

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
