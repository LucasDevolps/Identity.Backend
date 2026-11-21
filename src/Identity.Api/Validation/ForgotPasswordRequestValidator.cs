using FluentValidation;
using Identity.Api.Http;

namespace Identity.Api.Validation;

public sealed class ForgotPasswordRequestValidator : AbstractValidator<ForgotPasswordRequest>
{
    public ForgotPasswordRequestValidator() =>
        RuleFor(request => request.Email).Cascade(CascadeMode.Stop).Required("email").MaxLength("email", RequestLimits.MaxEmailLength);
}
