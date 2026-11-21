using System.Net;
using Identity.IntegrationTests.Infrastructure;

namespace Identity.IntegrationTests;

public sealed class RateLimitingTests(SqlServerFixture sql, RedisFixture redis)
{
    private const string UnreachableRedis = "127.0.0.1:1,connectTimeout=500";

    [Fact]
    public async Task Two_instances_share_the_counter_through_redis()
    {
        var connection = await sql.CreateDatabaseAsync("redis");
        var deployment = $"shared-{Guid.NewGuid():N}"[..30];
        await using var first = Limited(new IdentityApiFactory(connection, redis.ConnectionString), deployment, permits: 3);
        await using var second = Limited(new IdentityApiFactory(connection, redis.ConnectionString), deployment, permits: 3);
        var a = first.CreateAuthClient();
        var b = second.CreateAuthClient();

        Assert.Equal(HttpStatusCode.Unauthorized, (await a.LoginAsync("someone@example.com", "x")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await a.LoginAsync("someone@example.com", "x")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await b.LoginAsync("someone@example.com", "x")).StatusCode);
        var limited = await b.LoginAsync("someone@example.com", "x");

        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.True(int.Parse(limited.Headers.GetValues("Retry-After").Single(), System.Globalization.CultureInfo.InvariantCulture) is > 0 and <= 60);
        Assert.Equal("rate_limited", (await AuthClient.JsonAsync(limited)).GetProperty("code").GetString());
        Assert.Contains("no-store", limited.Headers.CacheControl!.ToString(), StringComparison.Ordinal);

        var otherIp = first.CreateAuthClient();
        otherIp.RemoteIp = "192.0.2.99";
        Assert.Equal(HttpStatusCode.Unauthorized, (await otherIp.LoginAsync("someone@example.com", "x")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await first.CreateAuthClient().GetAsync("/health/ready")).StatusCode);
    }

    [Fact]
    public async Task Separate_deployments_keep_separate_counters()
    {
        var connection = await sql.CreateDatabaseAsync("redisdeploy");
        await using var clientA = Limited(new IdentityApiFactory(connection, redis.ConnectionString), $"a-{Guid.NewGuid():N}"[..20], permits: 1);
        await using var clientB = Limited(new IdentityApiFactory(connection, redis.ConnectionString), $"b-{Guid.NewGuid():N}"[..20], permits: 1);

        await clientA.CreateAuthClient().LoginAsync("x@example.com", "x");
        Assert.Equal(HttpStatusCode.TooManyRequests, (await clientA.CreateAuthClient().LoginAsync("x@example.com", "x")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await clientB.CreateAuthClient().LoginAsync("x@example.com", "x")).StatusCode);
    }

    [Fact]
    public async Task Authenticated_policies_are_partitioned_per_user()
    {
        var connection = await sql.CreateDatabaseAsync("peruser");
        await using var factory = new IdentityApiFactory(connection, redis.ConnectionString)
            .With("Deployment:Id", $"u-{Guid.NewGuid():N}"[..20])
            .With("RateLimiting:Policies:password-change:PermitLimit", "1");
        var first = await Sessions.SignInAsync(factory, await factory.User().CreateAsync());
        var second = await Sessions.SignInAsync(factory, await factory.User().CreateAsync());

        await first.PostJsonAsync("/api/auth/password/change", new { currentPassword = "wrong password!!", newPassword = "Another long passphrase 1" });
        var limited = await first.PostJsonAsync("/api/auth/password/change", new { currentPassword = "wrong password!!", newPassword = "Another long passphrase 1" });
        var other = await second.PostJsonAsync("/api/auth/password/change", new { currentPassword = "wrong password!!", newPassword = "Another long passphrase 1" });

        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, other.StatusCode);
    }

    [Fact]
    public async Task Unavailable_redis_falls_back_to_local_limits_by_default()
    {
        await using var factory = Limited(new IdentityApiFactory(await sql.CreateDatabaseAsync("fallback"), UnreachableRedis), "fallback", permits: 2);
        var client = factory.CreateAuthClient();

        await client.LoginAsync("x@example.com", "x");
        await client.LoginAsync("x@example.com", "x");
        var limited = await client.LoginAsync("x@example.com", "x");
        var ready = await client.GetAsync("/health/ready");

        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Equal("Degraded", await ready.Content.ReadAsStringAsync());
        Assert.Contains(factory.Logs.Entries, e => e.Contains("O Redis do rate limiting está indisponível", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Fail_closed_mode_refuses_sensitive_requests_when_redis_is_down()
    {
        await using var factory = Limited(new IdentityApiFactory(await sql.CreateDatabaseAsync("failclosed"), UnreachableRedis), "closed", permits: 5)
            .With("RateLimiting:RedisFailureMode", "FailClosed");
        var client = factory.CreateAuthClient();

        var response = await client.LoginAsync("x@example.com", "x");

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("rate_limit_unavailable", (await AuthClient.JsonAsync(response)).GetProperty("code").GetString());
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.GetAsync("/health/ready")).StatusCode);
    }

    [Fact]
    public async Task Fail_open_mode_lets_requests_through_when_redis_is_down()
    {
        await using var factory = Limited(new IdentityApiFactory(await sql.CreateDatabaseAsync("failopen"), UnreachableRedis), "open", permits: 1)
            .With("RateLimiting:RedisFailureMode", "FailOpen");
        var client = factory.CreateAuthClient();

        await client.LoginAsync("x@example.com", "x");

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync("x@example.com", "x")).StatusCode);
    }

    [Fact]
    public async Task Rate_limiting_can_be_disabled()
    {
        await using var factory = Limited(new IdentityApiFactory(await sql.CreateDatabaseAsync("disabled")), "disabled", permits: 1)
            .With("RateLimiting:Enabled", "false");
        var client = factory.CreateAuthClient();

        await client.LoginAsync("x@example.com", "x");

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync("x@example.com", "x")).StatusCode);
    }

    [Fact]
    public async Task Forgot_password_is_limited_per_ip()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("forgotlimit"))
            .With("RateLimiting:Policies:password-forgot:PermitLimit", "1");
        var client = factory.CreateAuthClient();

        await client.PostJsonAsync("/api/auth/password/forgot", new { email = "x@example.com" });

        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.PostJsonAsync("/api/auth/password/forgot", new { email = "x@example.com" })).StatusCode);
    }

    private static IdentityApiFactory Limited(IdentityApiFactory factory, string deployment, int permits) => factory
        .With("Deployment:Id", deployment)
        .With("RateLimiting:Policies:login:PermitLimit", permits.ToString(System.Globalization.CultureInfo.InvariantCulture))
        .With("RateLimiting:Policies:login:WindowSeconds", "60");
}
