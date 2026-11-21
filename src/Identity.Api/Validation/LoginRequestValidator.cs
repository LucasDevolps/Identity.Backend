using FluentValidation;
using Identity.Api.Http;
using Identity.Infrastructure.Turnstile;
using Microsoft.Extensions.Options;

namespace Identity.Api.Validation;

public sealed class LoginRequestValidator : AbstractValidator<LoginRequest>
{
    public LoginRequestValidator(IOptions<TurnstileOptions> turnstile)
    {
        ArgumentNullException.ThrowIfNull(turnstile);
        RuleFor(request => request.Email).Cascade(CascadeMode.Stop).Required("email").MaxLength("email", RequestLimits.MaxEmailLength);
        RuleFor(request => request.Password).Cascade(CascadeMode.Stop).Required("password").MaxLength("password", RequestLimits.MaxSecretLength);
        RuleFor(request => request.TurnstileToken).Cascade(CascadeMode.Stop)
            .RequiredText("turnstileToken")
            .MaxLength("turnstileToken", RequestLimits.MaxTurnstileTokenLength)
            .When(_ => turnstile.Value.Enabled);
    }
}
