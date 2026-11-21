using FluentValidation;
using Identity.Api.Http;

namespace Identity.Api.Validation;

public sealed class PasswordConfirmationRequestValidator : AbstractValidator<PasswordConfirmationRequest>
{
    public PasswordConfirmationRequestValidator() =>
        RuleFor(request => request.Password).Cascade(CascadeMode.Stop).Required("password").MaxLength("password", RequestLimits.MaxSecretLength);
}
