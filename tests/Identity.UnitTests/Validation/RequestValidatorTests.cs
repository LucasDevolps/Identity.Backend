using System.Globalization;
using FluentValidation.Results;
using Identity.Api.Http;
using Identity.Api.Validation;
using Identity.Infrastructure.Turnstile;
using Identity.UnitTests.Builders;
using Microsoft.Extensions.Options;

namespace Identity.UnitTests.Validation;

public sealed class RequestValidatorTests
{
    [Fact]
    public async Task Complete_login_is_valid()
    {
        var result = await LoginValidator().ValidateAsync(new LoginRequestBuilder().Build(), TestContext.Current.CancellationToken);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Login_without_email_and_password_reports_both_fields_as_required()
    {
        var result = await LoginValidator().ValidateAsync(new LoginRequestBuilder().WithEmail(null).WithPassword(string.Empty).Build(), TestContext.Current.CancellationToken);

        Assert.Equal([("Email", ValidationCodes.Required), ("Password", ValidationCodes.Required)], Failures(result));
    }

    [Fact]
    public async Task Login_password_made_of_spaces_is_still_a_password()
    {
        var result = await LoginValidator().ValidateAsync(new LoginRequestBuilder().WithPassword("   ").Build(), TestContext.Current.CancellationToken);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Login_rejects_values_over_the_length_limits()
    {
        var request = new LoginRequestBuilder().WithEmail(new string('a', RequestLimits.MaxEmailLength + 1)).WithPassword(new string('p', RequestLimits.MaxSecretLength + 1)).Build();

        var result = await LoginValidator().ValidateAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal([("Email", ValidationCodes.TooLong), ("Password", ValidationCodes.TooLong)], Failures(result));
    }

    [Fact]
    public async Task Mfa_verification_accepts_a_totp_code_alone()
    {
        var result = await new MfaVerifyRequestValidator().ValidateAsync(new MfaVerifyRequestBuilder().Build(), TestContext.Current.CancellationToken);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Mfa_verification_accepts_a_recovery_code_alone()
    {
        var request = new MfaVerifyRequestBuilder().WithCode(null).WithRecoveryCode("ABCD-EFGH-IJKL-MNOP").Build();

        var result = await new MfaVerifyRequestValidator().ValidateAsync(request, TestContext.Current.CancellationToken);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Mfa_verification_with_both_factors_asks_for_exactly_one()
    {
        var request = new MfaVerifyRequestBuilder().WithRecoveryCode("ABCD-EFGH-IJKL-MNOP").Build();

        var result = await new MfaVerifyRequestValidator().ValidateAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal([("Code", ValidationCodes.ExactlyOneRequired), ("RecoveryCode", ValidationCodes.ExactlyOneRequired)], Failures(result));
    }

    [Fact]
    public async Task Mfa_verification_without_factor_or_token_reports_every_field()
    {
        var request = new MfaVerifyRequestBuilder().WithMfaToken(null).WithCode(null).Build();

        var result = await new MfaVerifyRequestValidator().ValidateAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(
            [("MfaToken", ValidationCodes.Required), ("Code", ValidationCodes.ExactlyOneRequired), ("RecoveryCode", ValidationCodes.ExactlyOneRequired)],
            Failures(result));
    }

    [Fact]
    public async Task Mfa_code_longer_than_the_limit_is_rejected()
    {
        var request = new MfaVerifyRequestBuilder().WithCode(new string('1', RequestLimits.MaxCodeLength + 1)).Build();

        var result = await new MfaVerifyRequestValidator().ValidateAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal([("Code", ValidationCodes.TooLong)], Failures(result));
    }

    [Fact]
    public async Task New_user_needs_a_well_formed_email()
    {
        var result = await new CreateUserRequestValidator().ValidateAsync(new CreateUserRequestBuilder().WithEmail("not-an-email").Build(), TestContext.Current.CancellationToken);

        Assert.Equal([("Email", ValidationCodes.InvalidEmail)], Failures(result));
    }

    [Fact]
    public async Task New_user_display_name_cannot_be_blank_or_longer_than_the_domain_limit()
    {
        var blank = await new CreateUserRequestValidator().ValidateAsync(new CreateUserRequestBuilder().WithDisplayName("   ").Build(), TestContext.Current.CancellationToken);
        var tooLong = await new CreateUserRequestValidator().ValidateAsync(
            new CreateUserRequestBuilder().WithDisplayName(new string('n', RequestLimits.MaxDisplayNameLength + 1)).Build(),
            TestContext.Current.CancellationToken);
        var trimmed = await new CreateUserRequestValidator().ValidateAsync(
            new CreateUserRequestBuilder().WithDisplayName($"  {new string('n', RequestLimits.MaxDisplayNameLength)}  ").Build(),
            TestContext.Current.CancellationToken);

        Assert.Equal([("DisplayName", ValidationCodes.Required)], Failures(blank));
        Assert.Equal([("DisplayName", ValidationCodes.TooLong)], Failures(tooLong));
        Assert.True(trimmed.IsValid);
    }

    [Fact]
    public async Task Login_requires_the_turnstile_token_when_turnstile_is_enabled()
    {
        var token = TestContext.Current.CancellationToken;

        var missing = await LoginValidator().ValidateAsync(new LoginRequestBuilder().WithTurnstileToken("  ").Build(), token);
        var tooLong = await LoginValidator().ValidateAsync(new LoginRequestBuilder().WithTurnstileToken(new string('t', RequestLimits.MaxTurnstileTokenLength + 1)).Build(), token);

        Assert.Equal([("TurnstileToken", ValidationCodes.Required)], Failures(missing));
        Assert.Equal([("TurnstileToken", ValidationCodes.TooLong)], Failures(tooLong));
    }

    [Fact]
    public async Task Login_without_turnstile_token_is_valid_when_turnstile_is_disabled()
    {
        var result = await LoginValidator(turnstileEnabled: false).ValidateAsync(new LoginRequestBuilder().WithTurnstileToken(null).Build(), TestContext.Current.CancellationToken);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Valid_administrator_request_passes()
    {
        var result = await new CreateUserRequestValidator().ValidateAsync(new CreateUserRequestBuilder().AsAdministrator().Build(), TestContext.Current.CancellationToken);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Messages_follow_the_current_ui_culture_while_codes_stay_the_same()
    {
        var request = new LoginRequestBuilder().WithEmail(null).Build();
        var original = CultureInfo.CurrentUICulture;
        ValidationResult english;
        ValidationResult portuguese;
        try
        {
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en");
            english = await LoginValidator().ValidateAsync(request, TestContext.Current.CancellationToken);
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("pt-BR");
            portuguese = await LoginValidator().ValidateAsync(request, TestContext.Current.CancellationToken);
        }
        finally
        {
            CultureInfo.CurrentUICulture = original;
        }

        Assert.Equal("The 'email' field is required.", english.Errors.Single().ErrorMessage);
        Assert.Equal("O campo 'email' é obrigatório.", portuguese.Errors.Single().ErrorMessage);
        Assert.Equal(english.Errors.Single().ErrorCode, portuguese.Errors.Single().ErrorCode);
    }

    [Fact]
    public async Task Simple_requests_require_every_field()
    {
        var token = TestContext.Current.CancellationToken;
        Assert.Equal([("MfaToken", ValidationCodes.Required)], Failures(await new MfaTokenRequestValidator().ValidateAsync(new MfaTokenRequest(null), token)));
        Assert.Equal([("MfaToken", ValidationCodes.Required), ("Code", ValidationCodes.Required)], Failures(await new MfaEnrollmentConfirmRequestValidator().ValidateAsync(new MfaEnrollmentConfirmRequest(null, null), token)));
        Assert.Equal([("CurrentPassword", ValidationCodes.Required), ("NewPassword", ValidationCodes.Required)], Failures(await new ChangePasswordRequestValidator().ValidateAsync(new ChangePasswordRequest(null, null), token)));
        Assert.Equal([("Email", ValidationCodes.Required)], Failures(await new ForgotPasswordRequestValidator().ValidateAsync(new ForgotPasswordRequest(null), token)));
        Assert.Equal([("Token", ValidationCodes.Required), ("NewPassword", ValidationCodes.Required)], Failures(await new ResetPasswordRequestValidator().ValidateAsync(new ResetPasswordRequest(null, null), token)));
        Assert.Equal([("Password", ValidationCodes.Required)], Failures(await new PasswordConfirmationRequestValidator().ValidateAsync(new PasswordConfirmationRequest(null), token)));
        Assert.Equal([("Code", ValidationCodes.Required)], Failures(await new CodeRequestValidator().ValidateAsync(new CodeRequest(null), token)));
        Assert.Equal([("Password", ValidationCodes.Required), ("Code", ValidationCodes.Required)], Failures(await new DisableMfaRequestValidator().ValidateAsync(new DisableMfaRequest(null, null), token)));
    }

    private static LoginRequestValidator LoginValidator(bool turnstileEnabled = true) =>
        new(Options.Create(new TurnstileOptions { Enabled = turnstileEnabled }));

    private static List<(string Property, string Code)> Failures(ValidationResult result) =>
        result.Errors.Select(failure => (failure.PropertyName, failure.ErrorCode)).ToList();
}
