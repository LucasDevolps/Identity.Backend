using FluentValidation;
using Identity.Api.Http;

namespace Identity.Api.Validation;

public sealed class MfaEnrollmentConfirmRequestValidator : AbstractValidator<MfaEnrollmentConfirmRequest>
{
    public MfaEnrollmentConfirmRequestValidator()
    {
        RuleFor(request => request.MfaToken).Cascade(CascadeMode.Stop).Required("mfaToken").MaxLength("mfaToken", RequestLimits.MaxCodeLength);
        RuleFor(request => request.Code).Cascade(CascadeMode.Stop).Required("code").MaxLength("code", RequestLimits.MaxCodeLength);
    }
}
