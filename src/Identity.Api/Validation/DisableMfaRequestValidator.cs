using FluentValidation;
using Identity.Api.Http;

namespace Identity.Api.Validation;

public sealed class DisableMfaRequestValidator : AbstractValidator<DisableMfaRequest>
{
    public DisableMfaRequestValidator()
    {
        RuleFor(request => request.Password).Cascade(CascadeMode.Stop).Required("password").MaxLength("password", RequestLimits.MaxSecretLength);
        RuleFor(request => request.Code).Cascade(CascadeMode.Stop).Required("code").MaxLength("code", RequestLimits.MaxCodeLength);
    }
}
