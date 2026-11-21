using FluentValidation;
using Identity.Api.Http;

namespace Identity.Api.Validation;

public sealed class LoginRequestValidator : AbstractValidator<LoginRequest>
{
    public LoginRequestValidator()
    {
        RuleFor(request => request.Email).Cascade(CascadeMode.Stop).Required("email").MaxLength("email", RequestLimits.MaxEmailLength);
        RuleFor(request => request.Password).Cascade(CascadeMode.Stop).Required("password").MaxLength("password", RequestLimits.MaxSecretLength);
    }
}
