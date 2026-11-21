using Identity.Application.Localization;
using Identity.Infrastructure.RateLimiting;
using Identity.UnitTests.Builders;
using Microsoft.Extensions.Configuration;

namespace Identity.UnitTests.Security;

public sealed class RateLimitingOptionsValidatorTests
{
    [Fact]
    public void Default_shape_is_valid_in_production()
    {
        Assert.True(Validator("Production").Validate(null, new RateLimitingOptionsBuilder().Build()).Succeeded);
    }

    [Fact]
    public void Local_fallback_is_no_longer_accepted()
    {
        var global = new RateLimitingOptionsBuilder().WithFailureMode(RedisFailureMode.LocalFallback).Build();
        var perPolicy = new RateLimitingOptionsBuilder().WithPolicy(RateLimitPolicies.Mfa, 10, 60, RedisFailureMode.LocalFallback).Build();

        Assert.Contains(Validator("Development").Validate(null, global).Failures!, f => f.Contains("LocalFallback", StringComparison.Ordinal));
        Assert.Contains(Validator("Development").Validate(null, perPolicy).Failures!, f => f.Contains("LocalFallback", StringComparison.Ordinal));
    }

    [Fact]
    public void Login_cannot_fail_open()
    {
        var options = new RateLimitingOptionsBuilder().WithPolicy(RateLimitPolicies.Login, 10, 60, RedisFailureMode.FailOpen).Build();

        Assert.Equal(["The login policy always fails closed when Redis is unavailable; FailOpen is not allowed for it."], Validator("Development").Validate(null, options).Failures);
    }

    [Fact]
    public void Limits_must_stay_in_range()
    {
        var options = new RateLimitingOptionsBuilder().WithPolicy(RateLimitPolicies.Mfa, 0, 86_401).Build();

        Assert.Single(Validator("Development").Validate(null, options).Failures!);
    }

    [Fact]
    public void Enabled_rate_limiting_requires_redis()
    {
        Assert.Equal(["ConnectionStrings:Redis is required when RateLimiting:Enabled is true."], Validator("Development", redis: null).Validate(null, new RateLimitingOptionsBuilder().Build()).Failures);
        Assert.True(Validator("Development", redis: null).Validate(null, new RateLimitingOptionsBuilder().Disabled().Build()).Succeeded);
    }

    [Fact]
    public void Partition_key_is_mandatory_in_production_and_must_be_long()
    {
        Assert.False(Validator("Production").Validate(null, new RateLimitingOptionsBuilder().WithPartitionKey(null).Build()).Succeeded);
        Assert.False(Validator("Development").Validate(null, new RateLimitingOptionsBuilder().WithPartitionKey("short").Build()).Succeeded);
        Assert.True(Validator("Development").Validate(null, new RateLimitingOptionsBuilder().WithPartitionKey(null).Build()).Succeeded);
    }

    [Fact]
    public void Failure_mode_is_resolved_per_policy_and_login_is_always_closed()
    {
        var options = new RateLimitingOptionsBuilder().WithFailureMode(RedisFailureMode.FailOpen).Build();

        Assert.Equal(RedisFailureMode.FailClosed, options.FailureModeFor(RateLimitPolicies.Login));
        Assert.Equal(RedisFailureMode.FailOpen, options.FailureModeFor(RateLimitPolicies.Refresh));
        Assert.Equal(RedisFailureMode.FailOpen, options.FailureModeFor(RateLimitPolicies.PasswordForgot));
        Assert.Equal(RedisFailureMode.FailClosed, new RateLimitingOptionsBuilder().Build().FailureModeFor(RateLimitPolicies.PasswordForgot));
    }

    private static RateLimitingOptionsValidator Validator(string environment, string? redis = "redis:6379") =>
        new(
            new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["ConnectionStrings:Redis"] = redis }).Build(),
            new TestHostEnvironment(environment),
            OperatorLocale.FromName("en"));
}
