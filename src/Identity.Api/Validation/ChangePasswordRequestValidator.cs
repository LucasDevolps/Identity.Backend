using FluentValidation;
using Identity.Api.Http;

namespace Identity.Api.Validation;

public sealed class ChangePasswordRequestValidator : AbstractValidator<ChangePasswordRequest>
{
    public ChangePasswordRequestValidator()
    {
        RuleFor(request => request.CurrentPassword).Cascade(CascadeMode.Stop).Required("currentPassword").MaxLength("currentPassword", RequestLimits.MaxSecretLength);
        RuleFor(request => request.NewPassword).Cascade(CascadeMode.Stop).Required("newPassword").MaxLength("newPassword", RequestLimits.MaxSecretLength);
    }
}
