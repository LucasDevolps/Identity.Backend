using System.Globalization;
using System.Net;
using Identity.IntegrationTests.Infrastructure;
using StackExchange.Redis;

namespace Identity.IntegrationTests;

public sealed class RateLimitingTests(SqlServerFixture sql, RedisFixture redis)
{
    private const string UnreachableRedis = "127.0.0.1:1,connectTimeout=500";

    [Fact]
    public async Task Two_instances_share_the_counter_through_redis()
    {
        var connection = await sql.CreateDatabaseAsync("redis");
        var deployment = NewDeployment("shared");
        await using var first = Limited(new IdentityApiFactory(connection, redis.ConnectionString), deployment, permits: 3);
        await using var second = Limited(new IdentityApiFactory(connection, redis.ConnectionString), deployment, permits: 3);
        var a = first.CreateAuthClient();
        var b = second.CreateAuthClient();

        Assert.Equal(HttpStatusCode.Unauthorized, (await a.LoginAsync("someone@example.com", "x")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await a.LoginAsync("someone@example.com", "x")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await b.LoginAsync("someone@example.com", "x")).StatusCode);
        var limited = await b.LoginAsync("someone@example.com", "x");

        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.True(RetryAfter(limited) is > 0 and <= 60);
        Assert.Equal("rate_limited", (await AuthClient.JsonAsync(limited)).GetProperty("code").GetString());
        Assert.Contains("no-store", limited.Headers.CacheControl!.ToString(), StringComparison.Ordinal);

        var otherIp = first.CreateAuthClient();
        otherIp.RemoteIp = "192.0.2.99";
        Assert.Equal(HttpStatusCode.Unauthorized, (await otherIp.LoginAsync("someone@example.com", "x")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await first.CreateAuthClient().GetAsync("/health/ready")).StatusCode);
    }

    [Fact]
    public async Task Concurrent_requests_on_two_instances_never_exceed_the_shared_limit()
    {
        var connection = await sql.CreateDatabaseAsync("redisrace");
        var deployment = NewDeployment("race");
        await using var first = Limited(new IdentityApiFactory(connection, redis.ConnectionString), deployment, permits: 10);
        await using var second = Limited(new IdentityApiFactory(connection, redis.ConnectionString), deployment, permits: 10);
        var clients = Enumerable.Range(0, 40).Select(i => (i % 2 == 0 ? first : second).CreateAuthClient()).ToList();

        var responses = await Task.WhenAll(clients.Select(client => client.LoginAsync("race@example.com", "x")));

        var statuses = string.Join(",", responses.GroupBy(r => (int)r.StatusCode).OrderBy(g => g.Key).Select(g => $"{g.Key}x{g.Count()}"));
        Assert.Equal("401x10,429x30", statuses);
        Assert.Equal(10, first.Siteverify.Calls.Count + second.Siteverify.Calls.Count);
    }

    [Fact]
    public async Task Client_cannot_pick_its_partition_with_forwarding_headers()
    {
        await using var factory = Limited(new IdentityApiFactory(await sql.CreateDatabaseAsync("spoof"), redis.ConnectionString), NewDeployment("spoof"), permits: 3);
        HttpStatusCode last = default;

        for (var i = 1; i <= 4; i++)
        {
            var spoofed = factory.CreateAuthClient();
            spoofed.RemoteIp = "198.51.100.7";
            spoofed.ForwardedFor = $"203.0.113.{i}";
            last = (await spoofed.LoginAsync("x@example.com", "x")).StatusCode;
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, last);
    }

    [Fact]
    public async Task Trusted_proxy_partitions_by_the_forwarded_client_address()
    {
        await using var factory = Limited(new IdentityApiFactory(await sql.CreateDatabaseAsync("trustedproxy"), redis.ConnectionString), NewDeployment("proxy"), permits: 1);
        var statuses = new List<HttpStatusCode>();

        foreach (var clientIp in new[] { "203.0.113.1", "203.0.113.2", "203.0.113.1" })
        {
            var proxied = factory.CreateAuthClient();
            proxied.RemoteIp = "10.0.0.1";
            proxied.ForwardedFor = clientIp;
            statuses.Add((await proxied.LoginAsync("x@example.com", "x")).StatusCode);
        }

        Assert.Equal([HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized, HttpStatusCode.TooManyRequests], statuses);
    }

    [Fact]
    public async Task Redis_keys_hold_neither_addresses_nor_emails()
    {
        var deployment = NewDeployment("keys");
        await using var factory = Limited(new IdentityApiFactory(await sql.CreateDatabaseAsync("rlkeys"), redis.ConnectionString), deployment, permits: 5);
        var session = await Sessions.SignInAsync(factory, await factory.User().WithEmail("keys.owner@example.com").CreateAsync());
        await session.PostJsonAsync("/api/auth/password/change", new { currentPassword = "wrong password!!", newPassword = "Another long passphrase 1" });

        await using var connection = await ConnectionMultiplexer.ConnectAsync(redis.ConnectionString);
        var keys = connection.GetServers().Single().Keys(pattern: $"identity:{deployment}:*").Select(k => k.ToString()).ToList();

        Assert.Contains(keys, k => k.StartsWith($"identity:{deployment}:rl:login:ip:", StringComparison.Ordinal));
        Assert.Contains(keys, k => k.StartsWith($"identity:{deployment}:rl:password-change:u:", StringComparison.Ordinal));
        Assert.Contains(keys, k => k.StartsWith($"identity:{deployment}:turnstile:", StringComparison.Ordinal));
        Assert.All(keys, k => Assert.Matches($"^identity:{deployment}:(rl:[a-z-]+:(ip|u):[0-9a-f]{{32}}|turnstile:[0-9a-f]{{64}})$", k));
        Assert.DoesNotContain(keys, k => k.Contains(IdentityApiFactory.DefaultRemoteIp, StringComparison.Ordinal) || k.Contains("keys.owner", StringComparison.OrdinalIgnoreCase));
        foreach (var key in keys.Where(k => k.Contains(":rl:", StringComparison.Ordinal)))
        {
            Assert.InRange((await connection.GetDatabase().KeyTimeToLiveAsync(key))!.Value, TimeSpan.FromSeconds(1), TimeSpan.FromMinutes(15));
        }
    }

    [Fact]
    public async Task Counter_is_released_when_the_window_ends()
    {
        await using var factory = Limited(new IdentityApiFactory(await sql.CreateDatabaseAsync("window"), redis.ConnectionString), NewDeployment("window"), permits: 1)
            .With("RateLimiting:Policies:login:WindowSeconds", "1");
        var client = factory.CreateAuthClient();

        await client.LoginAsync("x@example.com", "x");
        var limited = await client.LoginAsync("x@example.com", "x");
        await Task.Delay(TimeSpan.FromMilliseconds(1300), TestContext.Current.CancellationToken);
        var released = await client.LoginAsync("x@example.com", "x");

        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.Equal(1, RetryAfter(limited));
        Assert.Equal(HttpStatusCode.Unauthorized, released.StatusCode);
    }

    [Fact]
    public async Task Separate_deployments_keep_separate_counters()
    {
        var connection = await sql.CreateDatabaseAsync("redisdeploy");
        await using var clientA = Limited(new IdentityApiFactory(connection, redis.ConnectionString), NewDeployment("a"), permits: 1);
        await using var clientB = Limited(new IdentityApiFactory(connection, redis.ConnectionString), NewDeployment("b"), permits: 1);

        await clientA.CreateAuthClient().LoginAsync("x@example.com", "x");
        Assert.Equal(HttpStatusCode.TooManyRequests, (await clientA.CreateAuthClient().LoginAsync("x@example.com", "x")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await clientB.CreateAuthClient().LoginAsync("x@example.com", "x")).StatusCode);
    }

    [Fact]
    public async Task Authenticated_policies_are_partitioned_per_user()
    {
        var connection = await sql.CreateDatabaseAsync("peruser");
        await using var factory = new IdentityApiFactory(connection, redis.ConnectionString)
            .With("Deployment:Id", NewDeployment("u"))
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
    public async Task Unavailable_redis_makes_login_answer_503_without_a_local_counter()
    {
        await using var factory = Limited(new IdentityApiFactory(await sql.CreateDatabaseAsync("redisdown"), UnreachableRedis), "redisdown", permits: 100);
        var user = await factory.User().CreateAsync();
        var client = factory.CreateAuthClient();
        client.AcceptLanguage = "en";

        var response = await client.LoginAsync(user.Email, user.Password);
        var ready = await client.GetAsync("/health/ready");

        var problem = await AuthClient.JsonAsync(response);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("rate_limit_unavailable", problem.GetProperty("code").GetString());
        Assert.Equal("Rate limiting is temporarily unavailable. Try again shortly.", problem.GetProperty("title").GetString());
        Assert.Equal(30, RetryAfter(response));
        Assert.Empty(factory.Siteverify.Calls);
        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Equal("Degraded", await ready.Content.ReadAsStringAsync());
        Assert.Contains(factory.Logs.Entries, e => e.Contains("O Redis do rate limiting está indisponível", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Login_stays_closed_even_when_the_global_failure_mode_is_fail_open()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("failopen"), UnreachableRedis)
            .With("Deployment:Id", "failopen")
            .With("RateLimiting:RedisFailureMode", "FailOpen");
        var client = factory.CreateAuthClient();

        var login = await client.LoginAsync("x@example.com", "x");
        var forgot = await client.PostJsonAsync("/api/auth/password/forgot", new { email = "x@example.com" });

        Assert.Equal(HttpStatusCode.ServiceUnavailable, login.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, forgot.StatusCode);
    }

    [Fact]
    public async Task Without_redis_refresh_fails_open_and_anonymous_password_routes_fail_closed()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("redismodes"), UnreachableRedis).With("Deployment:Id", "redismodes");
        var client = factory.CreateAuthClient();

        var refresh = await client.RefreshAsync();
        var forgot = await client.PostJsonAsync("/api/auth/password/forgot", new { email = "x@example.com" });
        var reset = await client.PostJsonAsync("/api/auth/password/reset", new { token = "x", newPassword = "Another long passphrase 1" });

        Assert.Equal(HttpStatusCode.Unauthorized, refresh.StatusCode);
        Assert.Equal("invalid_credentials", (await AuthClient.JsonAsync(refresh)).GetProperty("code").GetString());
        Assert.Equal(HttpStatusCode.ServiceUnavailable, forgot.StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, reset.StatusCode);
    }

    [Fact]
    public async Task Policy_failure_mode_can_be_overridden()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("policymode"), UnreachableRedis)
            .With("Deployment:Id", "policymode")
            .With("RateLimiting:Policies:password-forgot:PermitLimit", "5")
            .With("RateLimiting:Policies:password-forgot:WindowSeconds", "900")
            .With("RateLimiting:Policies:password-forgot:RedisFailureMode", "FailOpen")
            .With("RateLimiting:Policies:refresh:RedisFailureMode", "FailClosed");
        var client = factory.CreateAuthClient();

        Assert.Equal(HttpStatusCode.Accepted, (await client.PostJsonAsync("/api/auth/password/forgot", new { email = "x@example.com" })).StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.RefreshAsync()).StatusCode);
    }

    [Fact]
    public async Task Removed_local_fallback_and_unsafe_modes_prevent_startup()
    {
        var connection = await sql.CreateDatabaseAsync("rlconfig");
        foreach (var (key, value) in new[]
        {
            ("RateLimiting:RedisFailureMode", "LocalFallback"),
            ("RateLimiting:Policies:login:RedisFailureMode", "FailOpen"),
            ("ConnectionStrings:Redis", ""),
            ("RateLimiting:PartitionKey", "short"),
        })
        {
            await using var factory = new IdentityApiFactory(connection).With(key, value).With("Turnstile:Enabled", "false");
            Assert.ThrowsAny<Exception>(() => factory.Start());
        }
    }

    [Fact]
    public async Task Rate_limiting_can_be_disabled()
    {
        await using var factory = Limited(new IdentityApiFactory(await sql.CreateDatabaseAsync("disabled")), NewDeployment("disabled"), permits: 1)
            .With("RateLimiting:Enabled", "false");
        var client = factory.CreateAuthClient();

        await client.LoginAsync("x@example.com", "x");

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync("x@example.com", "x")).StatusCode);
        Assert.Equal("Degraded", await (await client.GetAsync("/health/ready")).Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Forgot_password_is_limited_per_ip()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("forgotlimit"))
            .With("Deployment:Id", NewDeployment("forgot"))
            .With("RateLimiting:Policies:password-forgot:PermitLimit", "1");
        var client = factory.CreateAuthClient();

        await client.PostJsonAsync("/api/auth/password/forgot", new { email = "x@example.com" });

        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.PostJsonAsync("/api/auth/password/forgot", new { email = "x@example.com" })).StatusCode);
    }

    private static string NewDeployment(string prefix) => $"{prefix}-{Guid.NewGuid():N}"[..Math.Min(prefix.Length + 21, 40)];

    private static int RetryAfter(HttpResponseMessage response) =>
        int.Parse(response.Headers.GetValues("Retry-After").Single(), CultureInfo.InvariantCulture);

    private static IdentityApiFactory Limited(IdentityApiFactory factory, string deployment, int permits) => factory
        .With("Deployment:Id", deployment)
        .With("RateLimiting:Policies:login:PermitLimit", permits.ToString(CultureInfo.InvariantCulture))
        .With("RateLimiting:Policies:login:WindowSeconds", "60");
}
