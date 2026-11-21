using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using Identity.Application.Security;
using Identity.Infrastructure.Persistence;
using Identity.IntegrationTests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

public sealed class SecretsTests(SqlServerFixture sql)
{
    [Fact]
    public async Task Logs_traces_and_audit_never_contain_credentials_tokens_or_codes()
    {
        var telemetry = new ConcurrentQueue<string>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = _ => true,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity =>
            {
                telemetry.Enqueue(activity.DisplayName);
                foreach (var tag in activity.TagObjects)
                {
                    telemetry.Enqueue($"{tag.Key}={tag.Value}");
                }

                foreach (var activityEvent in activity.Events)
                {
                    telemetry.Enqueue(activityEvent.Name + string.Join(",", activityEvent.Tags.Select(t => $"{t.Key}={t.Value}")));
                }
            },
        };
        ActivitySource.AddActivityListener(listener);

        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("secrets"))
            .With("Logging:LogLevel:Default", "Trace")
            .With("Logging:LogLevel:Microsoft.EntityFrameworkCore", "Trace")
            .With("Logging:LogLevel:Microsoft.AspNetCore", "Trace");
        var secrets = new List<string>();
        var user = await factory.User().CreateAsync();
        secrets.Add(user.Password);

        var client = factory.CreateAuthClient();
        var (_, csrf) = await client.CsrfAsync();
        secrets.Add(csrf);
        Assert.Equal(HttpStatusCode.OK, (await client.LoginAsync(user.Email, user.Password)).StatusCode);
        secrets.Add(client.AccessToken!);
        secrets.Add(client.RefreshToken!);
        Assert.Equal(HttpStatusCode.OK, (await client.RefreshAsync()).StatusCode);
        secrets.Add(client.AccessToken!);
        secrets.Add(client.RefreshToken!);
        await client.GetAsync("/api/auth/me");

        var setup = await AuthClient.JsonAsync(await client.PostJsonAsync("/api/account/mfa/totp/setup", new { password = user.Password }));
        var secretText = setup.GetProperty("secret").GetString()!;
        secrets.Add(secretText);
        var code = TotpCode(secretText, factory);
        var confirm = await AuthClient.JsonAsync(await client.PostJsonAsync("/api/account/mfa/totp/confirm", new { code }));
        var recoveryCodes = confirm.GetProperty("recoveryCodes").EnumerateArray().Select(c => c.GetString()!).ToList();
        secrets.AddRange(recoveryCodes);
        factory.Clock.Advance(TimeSpan.FromSeconds(31));

        var mfaClient = factory.CreateAuthClient();
        var challenge = (await AuthClient.JsonAsync(await mfaClient.LoginAsync(user.Email, user.Password))).GetProperty("mfaToken").GetString()!;
        secrets.Add(challenge);
        Assert.Equal(HttpStatusCode.OK, (await mfaClient.PostWithCsrfAsync("/api/auth/login/mfa", new { mfaToken = challenge, recoveryCode = recoveryCodes[0] })).StatusCode);
        secrets.Add(mfaClient.AccessToken!);

        const string newPassword = "Brand new secret passphrase 77";
        secrets.Add(newPassword);
        await mfaClient.PostJsonAsync("/api/auth/password/change", new { currentPassword = user.Password, newPassword });
        await factory.CreateAuthClient().PostJsonAsync("/api/auth/password/forgot", new { email = user.Email });
        var resetToken = TestEmailSender.TokenFrom(await factory.Emails.WaitForAsync(user.Email, "redefinição"));
        secrets.Add(resetToken);
        const string resetPassword = "Reset secret passphrase 88";
        secrets.Add(resetPassword);
        Assert.Equal(HttpStatusCode.NoContent, (await factory.CreateAuthClient().PostJsonAsync("/api/auth/password/reset", new { token = resetToken, newPassword = resetPassword })).StatusCode);
        await factory.CreateAuthClient().LoginAsync(user.Email, "a wrong password attempt");
        secrets.Add("a wrong password attempt");

        var audit = await factory.WithScopeAsync(s => s.GetRequiredService<IdentityDbContext>().AuditEvents.AsNoTracking().ToListAsync());
        var haystacks = factory.Logs.Entries
            .Concat(telemetry)
            .Concat(audit.Select(a => $"{a.EventType} {a.Outcome} {a.Detail}"))
            .ToList();

        Assert.True(factory.Logs.Entries.Count > 50);
        Assert.Contains(factory.Logs.Entries, e => e.Contains("Evento de segurança", StringComparison.Ordinal));
        foreach (var secret in secrets.Distinct())
        {
            Assert.DoesNotContain(haystacks, entry => entry.Contains(secret, StringComparison.Ordinal));
        }

        Assert.DoesNotContain(haystacks, entry => entry.Contains($"\"code\":\"{code}\"", StringComparison.Ordinal) || entry.Contains($"code={code}", StringComparison.Ordinal));
        Assert.DoesNotContain(haystacks, entry => entry.Contains("Bearer ey", StringComparison.Ordinal));
        Assert.DoesNotContain(haystacks, entry => entry.Contains(AuthClient.RefreshCookieName + "=", StringComparison.Ordinal));
    }

    private static string TotpCode(string base32Secret, IdentityApiFactory factory)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var bytes = new List<byte>();
        int buffer = 0, bits = 0;
        foreach (var c in base32Secret)
        {
            buffer = (buffer << 5) | alphabet.IndexOf(c, StringComparison.Ordinal);
            bits += 5;
            if (bits >= 8)
            {
                bytes.Add((byte)((buffer >> (bits - 8)) & 0xFF));
                bits -= 8;
            }
        }

        return Totp.Compute([.. bytes], Totp.TimeStepAt(factory.Clock.GetUtcNow()));
    }
}
