using FluentValidation;
using Identity.Api.Http;

namespace Identity.Api.Validation;

public sealed class ResetPasswordRequestValidator : AbstractValidator<ResetPasswordRequest>
{
    public ResetPasswordRequestValidator()
    {
        RuleFor(request => request.Token).Cascade(CascadeMode.Stop).Required("token").MaxLength("token", RequestLimits.MaxCodeLength);
        RuleFor(request => request.NewPassword).Cascade(CascadeMode.Stop).Required("newPassword").MaxLength("newPassword", RequestLimits.MaxSecretLength);
    }
}
