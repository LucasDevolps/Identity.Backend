using System.Net;
using System.Text;
using Identity.Application.Security;
using Identity.Infrastructure.Persistence;
using Identity.IntegrationTests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;

namespace Identity.IntegrationTests;

public sealed class MfaTests(SqlServerFixture sql)
{
    private Task<IdentityApiFactory> FactoryAsync() => sql.SharedFactoryAsync(nameof(MfaTests));

    [Fact]
    public async Task User_enrolls_totp_and_next_login_requires_the_second_factor()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().CreateAsync();
        var client = await Sessions.SignInAsync(factory, user);

        var setup = await client.PostJsonAsync("/api/account/mfa/totp/setup", new { password = user.Password });
        var setupBody = await AuthClient.JsonAsync(setup);
        var secret = Base32Decode(setupBody.GetProperty("secret").GetString()!);
        Assert.StartsWith("otpauth://totp/", setupBody.GetProperty("otpauthUri").GetString());
        var confirm = await client.PostJsonAsync("/api/account/mfa/totp/confirm", new { code = Totp.Compute(secret, Totp.TimeStepAt(factory.Clock.GetUtcNow())) });

        Assert.Equal(HttpStatusCode.OK, confirm.StatusCode);
        Assert.Equal(RecoveryCodes.Count, (await AuthClient.JsonAsync(confirm)).GetProperty("recoveryCodes").GetArrayLength());
        factory.Clock.Advance(TimeSpan.FromSeconds(31));

        var login = await factory.CreateAuthClient().LoginAsync(user.Email, user.Password);
        var challenge = await AuthClient.JsonAsync(login);
        Assert.Equal("mfa_required", challenge.GetProperty("status").GetString());
        Assert.False(challenge.TryGetProperty("accessToken", out _));
        Assert.Null(AuthClient.SetCookie(login, AuthClient.RefreshCookieName));
    }

    [Fact]
    public async Task Totp_login_marks_amr_and_rejects_replay_of_the_same_code()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().WithMfa().CreateAsync();
        var client = factory.CreateAuthClient();
        var code = user.TotpCode(factory.Clock.GetUtcNow());

        var first = await VerifyAsync(client, user, code);
        var replay = await VerifyAsync(factory.CreateAuthClient(), user, code);

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Contains("mfa", new JsonWebToken(client.AccessToken).Claims.Where(c => c.Type == "amr").Select(c => c.Value));
        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
    }

    [Fact]
    public async Task Challenge_is_exhausted_after_max_attempts()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().WithMfa().CreateAsync();
        var client = factory.CreateAuthClient();
        var challenge = (await AuthClient.JsonAsync(await client.LoginAsync(user.Email, user.Password))).GetProperty("mfaToken").GetString();

        for (var i = 0; i < 5; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostWithCsrfAsync("/api/auth/login/mfa", new { mfaToken = challenge, code = "000000" })).StatusCode);
        }

        var correct = await client.PostWithCsrfAsync("/api/auth/login/mfa", new { mfaToken = challenge, code = user.TotpCode(factory.Clock.GetUtcNow()) });
        Assert.Equal(HttpStatusCode.Unauthorized, correct.StatusCode);
    }

    [Fact]
    public async Task Challenge_expires()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().WithMfa().CreateAsync();
        var client = factory.CreateAuthClient();
        var challenge = (await AuthClient.JsonAsync(await client.LoginAsync(user.Email, user.Password))).GetProperty("mfaToken").GetString();

        factory.Clock.Advance(TimeSpan.FromMinutes(6));

        Assert.Equal(HttpStatusCode.Unauthorized,
            (await client.PostWithCsrfAsync("/api/auth/login/mfa", new { mfaToken = challenge, code = user.TotpCode(factory.Clock.GetUtcNow()) })).StatusCode);
    }

    [Fact]
    public async Task Recovery_code_works_once()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().WithMfa().CreateAsync();

        var first = await RecoverAsync(factory, user, user.RecoveryCodes[0].ToLowerInvariant());
        var second = await RecoverAsync(factory, user, user.RecoveryCodes[0]);

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, second.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await RecoverAsync(factory, user, user.RecoveryCodes[1])).StatusCode);
    }

    [Fact]
    public async Task Verify_requires_exactly_one_factor()
    {
        var factory = await FactoryAsync();
        var response = await factory.CreateAuthClient().PostWithCsrfAsync("/api/auth/login/mfa", new { mfaToken = "x", code = "123456", recoveryCode = "AAAA-BBBB-CCCC-DDDD" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Secrets_and_recovery_codes_are_protected_at_rest()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().WithMfa().CreateAsync();

        var stored = await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().Users.Include(u => u.RecoveryCodes).AsNoTracking().SingleAsync(u => u.Id == user.Id));

        Assert.DoesNotContain(Base32.Encode(user.TotpSecret!), stored.TotpSecretProtected!, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToBase64String(user.TotpSecret!), stored.TotpSecretProtected!, StringComparison.Ordinal);
        Assert.All(stored.RecoveryCodes, code => Assert.Equal(32, code.Hash.Length));
        var allHashes = string.Join(",", stored.RecoveryCodes.Select(c => Encoding.UTF8.GetString(c.Hash)));
        Assert.DoesNotContain(user.RecoveryCodes[0].Replace("-", string.Empty, StringComparison.Ordinal), allHashes, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Recovery_codes_can_be_regenerated_with_a_valid_code()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().WithMfa().CreateAsync();
        var client = await Sessions.SignInAsync(factory, user);

        var invalid = await client.PostJsonAsync("/api/account/mfa/recovery-codes", new { code = "000000" });
        var valid = await client.PostJsonAsync("/api/account/mfa/recovery-codes", new { code = user.TotpCode(factory.Clock.GetUtcNow()) });

        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        Assert.Equal(HttpStatusCode.OK, valid.StatusCode);
        factory.Clock.Advance(TimeSpan.FromSeconds(31));
        Assert.Equal(HttpStatusCode.Unauthorized, (await RecoverAsync(factory, user, user.RecoveryCodes[2])).StatusCode);
    }

    [Fact]
    public async Task Regular_user_can_disable_mfa_which_revokes_sessions()
    {
        var factory = await FactoryAsync();
        var user = await factory.User().WithMfa().CreateAsync();
        var client = await Sessions.SignInAsync(factory, user);

        var wrong = await client.PostJsonAsync("/api/account/mfa/disable", new { password = "wrong password!!", code = user.TotpCode(factory.Clock.GetUtcNow()) });
        var disabled = await client.PostJsonAsync("/api/account/mfa/disable", new { password = user.Password, code = user.TotpCode(factory.Clock.GetUtcNow()) });

        Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, disabled.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/auth/me")).StatusCode);
        var login = await factory.CreateAuthClient().LoginAsync(user.Email, user.Password);
        Assert.Equal("authenticated", (await AuthClient.JsonAsync(login)).GetProperty("status").GetString());
    }

    [Fact]
    public async Task Setup_rules_are_enforced()
    {
        var factory = await FactoryAsync();
        var enrolled = await factory.User().WithMfa().CreateAsync();
        var enrolledClient = await Sessions.SignInAsync(factory, enrolled);
        var plain = await factory.User().CreateAsync();
        var plainClient = await Sessions.SignInAsync(factory, plain);

        Assert.Equal(HttpStatusCode.Conflict, (await enrolledClient.PostJsonAsync("/api/account/mfa/totp/setup", new { password = enrolled.Password })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await plainClient.PostJsonAsync("/api/account/mfa/totp/setup", new { password = "wrong password!!" })).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await plainClient.PostJsonAsync("/api/account/mfa/totp/confirm", new { code = "123456" })).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await plainClient.PostJsonAsync("/api/account/mfa/disable", new { password = plain.Password, code = "123456" })).StatusCode);
        await plainClient.PostJsonAsync("/api/account/mfa/totp/setup", new { password = plain.Password });
        Assert.Equal(HttpStatusCode.BadRequest, (await plainClient.PostJsonAsync("/api/account/mfa/totp/confirm", new { code = "000000" })).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await enrolledClient.PostJsonAsync("/api/account/mfa/totp/confirm", new { code = "123456" })).StatusCode);
    }

    [Fact]
    public async Task Administrator_without_mfa_must_enroll_before_getting_a_session()
    {
        var factory = await FactoryAsync();
        var admin = await factory.User().Administrator().CreateAsync();
        var client = factory.CreateAuthClient();

        var login = await AuthClient.JsonAsync(await client.LoginAsync(admin.Email, admin.Password));
        Assert.Equal("mfa_enrollment_required", login.GetProperty("status").GetString());
        var mfaToken = login.GetProperty("mfaToken").GetString();
        var enrollment = await AuthClient.JsonAsync(await client.PostWithCsrfAsync("/api/auth/login/mfa/enrollment", new { mfaToken }));
        var secret = Base32Decode(enrollment.GetProperty("secret").GetString()!);

        var wrong = await client.PostWithCsrfAsync("/api/auth/login/mfa/enrollment/confirm", new { mfaToken, code = "000000" });
        var confirm = await client.PostWithCsrfAsync("/api/auth/login/mfa/enrollment/confirm", new { mfaToken, code = Totp.Compute(secret, Totp.TimeStepAt(factory.Clock.GetUtcNow())) });

        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        Assert.Equal(HttpStatusCode.OK, confirm.StatusCode);
        var body = await AuthClient.JsonAsync(confirm);
        Assert.Equal(RecoveryCodes.Count, body.GetProperty("recoveryCodes").GetArrayLength());
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/admin/users")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostWithCsrfAsync("/api/auth/login/mfa/enrollment", new { mfaToken })).StatusCode);
    }

    [Fact]
    public async Task Administrator_cannot_disable_required_mfa()
    {
        var factory = await FactoryAsync();
        var admin = await factory.User().Administrator().WithMfa().CreateAsync();
        var client = await Sessions.SignInAsync(factory, admin);

        var response = await client.PostJsonAsync("/api/account/mfa/disable", new { password = admin.Password, code = admin.TotpCode(factory.Clock.GetUtcNow()) });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("mfa_required_for_administrators", (await AuthClient.JsonAsync(response)).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Enrollment_endpoints_reject_unknown_challenges()
    {
        var factory = await FactoryAsync();
        var client = factory.CreateAuthClient();
        var token = OpaqueToken.Create().Value;

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostWithCsrfAsync("/api/auth/login/mfa/enrollment", new { mfaToken = token })).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostWithCsrfAsync("/api/auth/login/mfa/enrollment/confirm", new { mfaToken = token, code = "123456" })).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostWithCsrfAsync("/api/auth/login/mfa", new { mfaToken = token, code = "123456" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostWithCsrfAsync("/api/auth/login/mfa/enrollment", new { })).StatusCode);
    }

    [Fact]
    public async Task Account_endpoints_validate_payloads()
    {
        var factory = await FactoryAsync();
        var client = await Sessions.SignInAsync(factory, await factory.User().CreateAsync());

        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostJsonAsync("/api/account/mfa/totp/setup", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostJsonAsync("/api/account/mfa/totp/confirm", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostJsonAsync("/api/account/mfa/disable", new { password = "x" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostJsonAsync("/api/account/mfa/recovery-codes", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostWithCsrfAsync("/api/auth/login/mfa/enrollment/confirm", new { mfaToken = "x" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostJsonAsync("/api/auth/password/change", new { currentPassword = "x" })).StatusCode);
    }

    private static async Task<HttpResponseMessage> VerifyAsync(AuthClient client, TestUser user, string code)
    {
        var challenge = (await AuthClient.JsonAsync(await client.LoginAsync(user.Email, user.Password))).GetProperty("mfaToken").GetString();
        return await client.PostWithCsrfAsync("/api/auth/login/mfa", new { mfaToken = challenge, code });
    }

    private static async Task<HttpResponseMessage> RecoverAsync(IdentityApiFactory factory, TestUser user, string recoveryCode)
    {
        var client = factory.CreateAuthClient();
        var challenge = (await AuthClient.JsonAsync(await client.LoginAsync(user.Email, user.Password))).GetProperty("mfaToken").GetString();
        return await client.PostWithCsrfAsync("/api/auth/login/mfa", new { mfaToken = challenge, recoveryCode });
    }

    private static byte[] Base32Decode(string input)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var output = new List<byte>();
        int buffer = 0, bits = 0;
        foreach (var c in input)
        {
            buffer = (buffer << 5) | alphabet.IndexOf(c, StringComparison.Ordinal);
            bits += 5;
            if (bits >= 8)
            {
                output.Add((byte)((buffer >> (bits - 8)) & 0xFF));
                bits -= 8;
            }
        }

        return [.. output];
    }
}
