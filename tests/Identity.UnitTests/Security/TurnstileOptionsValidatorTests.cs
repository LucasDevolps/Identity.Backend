using Identity.Application.Localization;
using Identity.Infrastructure.Turnstile;
using Identity.UnitTests.Builders;
using Microsoft.Extensions.Configuration;

namespace Identity.UnitTests.Security;

public sealed class TurnstileOptionsValidatorTests
{
    [Fact]
    public void Real_keys_with_expectations_are_valid_in_production()
    {
        var result = Validator("Production").Validate(null, new TurnstileOptionsBuilder().Build());

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Production_requires_turnstile_to_be_enabled()
    {
        var result = Validator("Production").Validate(null, new TurnstileOptionsBuilder().Disabled().Build());

        Assert.Equal(["Turnstile:Enabled must be true in Production."], result.Failures);
    }

    [Fact]
    public void Disabled_turnstile_is_accepted_outside_production()
    {
        Assert.True(Validator("Development").Validate(null, new TurnstileOptionsBuilder().Disabled().WithSecret(null).Build()).Succeeded);
    }

    [Fact]
    public void Missing_secret_bad_url_and_timeout_are_reported_together()
    {
        var options = new TurnstileOptionsBuilder().WithSecret(" ").WithSiteverifyUrl("ftp://example.com").WithTimeout(31).Build();

        var failures = Validator("Development").Validate(null, options).Failures!.ToList();

        Assert.Equal(3, failures.Count);
        Assert.Contains(failures, f => f.StartsWith("Turnstile:SecretKey", StringComparison.Ordinal));
        Assert.Contains(failures, f => f.StartsWith("Turnstile:SiteverifyUrl", StringComparison.Ordinal));
        Assert.Contains(failures, f => f.StartsWith("Turnstile:TimeoutSeconds", StringComparison.Ordinal));
    }

    [Fact]
    public void Plain_http_siteverify_is_only_allowed_outside_production()
    {
        var options = new TurnstileOptionsBuilder().WithSiteverifyUrl("http://siteverify.local/verify").Build();

        Assert.True(Validator("Development").Validate(null, options).Succeeded);
        Assert.False(Validator("Production").Validate(null, options).Succeeded);
    }

    [Fact]
    public void Redis_is_required_to_reject_reused_tokens()
    {
        var result = Validator("Development", redis: null).Validate(null, new TurnstileOptionsBuilder().Build());

        Assert.Equal(["Turnstile:Enabled=true requires ConnectionStrings:Redis, which is used to reject reused tokens."], result.Failures);
    }

    [Fact]
    public void Test_keys_need_an_explicit_opt_in_in_production()
    {
        var withoutOptIn = new TurnstileOptionsBuilder().WithSecret(TurnstileTestKeys.AlwaysPassesSecret).WithoutExpectations().Build();
        var withOptIn = new TurnstileOptionsBuilder().WithSecret(TurnstileTestKeys.AlwaysPassesSecret).WithoutExpectations().AllowingTestKeys().Build();

        Assert.Equal(["The Cloudflare test keys are not accepted in Production without Turnstile:AllowTestKeys=true."], Validator("Production").Validate(null, withoutOptIn).Failures);
        Assert.True(Validator("Production").Validate(null, withOptIn).Succeeded);
        Assert.True(Validator("Testing").Validate(null, withoutOptIn).Succeeded);
    }

    [Fact]
    public void Real_keys_in_production_need_expected_action_and_hostnames()
    {
        var result = Validator("Production").Validate(null, new TurnstileOptionsBuilder().WithoutExpectations().Build());

        Assert.Equal(["In Production, Turnstile:ExpectedAction and Turnstile:ExpectedHostnames are required."], result.Failures);
    }

    [Fact]
    public void Secret_can_come_from_a_mounted_file()
    {
        var path = Path.Combine(Path.GetTempPath(), $"turnstile-{Guid.NewGuid():N}");
        File.WriteAllText(path, "  file-secret\n");
        try
        {
            var options = new TurnstileOptionsBuilder().WithSecretFile(path).Build();

            Assert.Equal("file-secret", options.ResolveSecret());
            Assert.True(Validator("Production").Validate(null, options).Succeeded);
        }
        finally
        {
            File.Delete(path);
        }

        Assert.Null(new TurnstileOptionsBuilder().WithSecretFile(path).Build().ResolveSecret());
    }

    [Fact]
    public void Only_the_documented_secrets_are_test_secrets()
    {
        Assert.True(TurnstileTestKeys.IsTestSecret(TurnstileTestKeys.AlwaysPassesSecret));
        Assert.True(TurnstileTestKeys.IsTestSecret(TurnstileTestKeys.AlwaysFailsSecret));
        Assert.True(TurnstileTestKeys.IsTestSecret(TurnstileTestKeys.AlreadySpentSecret));
        Assert.False(TurnstileTestKeys.IsTestSecret("0x4AAAAAAA-real-looking-secret"));
        Assert.False(TurnstileTestKeys.IsTestSecret(null));
    }

    private static TurnstileOptionsValidator Validator(string environment, string? redis = "redis:6379") =>
        new(
            new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["ConnectionStrings:Redis"] = redis }).Build(),
            new TestHostEnvironment(environment),
            OperatorLocale.FromName("en"));
}
