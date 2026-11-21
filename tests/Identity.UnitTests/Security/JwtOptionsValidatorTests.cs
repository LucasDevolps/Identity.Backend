using Identity.Application.Localization;
using Identity.Infrastructure;
using Identity.UnitTests.Builders;

namespace Identity.UnitTests.Security;

public sealed class JwtOptionsValidatorTests
{
    private readonly JwtOptionsValidator _validator = new(OperatorLocale.FromName("en"));

    [Fact]
    public void Valid_options_pass() => Assert.True(_validator.Validate(null, new JwtOptionsBuilder().Build()).Succeeded);

    [Fact]
    public void Relative_issuer_fails() => Assert.Contains("Issuer", _validator.Validate(null, new JwtOptionsBuilder().WithIssuer("auth").Build()).FailureMessage);

    [Fact]
    public void Missing_audience_fails() => Assert.Contains("Audiences", _validator.Validate(null, new JwtOptionsBuilder().WithAudiences().Build()).FailureMessage);

    [Fact]
    public void Long_access_token_lifetime_fails() =>
        Assert.Contains("AccessTokenMinutes", _validator.Validate(null, new JwtOptionsBuilder().WithAccessTokenMinutes(120).Build()).FailureMessage);

    [Fact]
    public void Invalid_key_fails() =>
        Assert.False(_validator.Validate(null, new JwtOptionsBuilder().WithPrivateKey("nope").Build()).Succeeded);

    [Fact]
    public void Invalid_clock_skew_fails()
    {
        var options = new JwtOptionsBuilder().Build();
        options.ClockSkewSeconds = 900;
        Assert.Contains("ClockSkewSeconds", _validator.Validate(null, options).FailureMessage);
    }
}
