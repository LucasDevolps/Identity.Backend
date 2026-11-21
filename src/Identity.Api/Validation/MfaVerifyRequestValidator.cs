using FluentValidation;
using Identity.Api.Http;
using Identity.Api.Resources;

namespace Identity.Api.Validation;

public sealed class MfaVerifyRequestValidator : AbstractValidator<MfaVerifyRequest>
{
    public MfaVerifyRequestValidator()
    {
        RuleFor(request => request.MfaToken).Cascade(CascadeMode.Stop).Required("mfaToken").MaxLength("mfaToken", RequestLimits.MaxCodeLength);
        RuleFor(request => request.Code).Cascade(CascadeMode.Stop)
            .Must((request, _) => HasExactlyOneFactor(request))
            .WithErrorCode(ValidationCodes.ExactlyOneRequired)
            .WithMessage(_ => Problems.Format(ApiMessages.ValidationExactlyOne, "code", "recoveryCode"))
            .MaxLength("code", RequestLimits.MaxCodeLength);
        RuleFor(request => request.RecoveryCode).Cascade(CascadeMode.Stop)
            .Must((request, _) => HasExactlyOneFactor(request))
            .WithErrorCode(ValidationCodes.ExactlyOneRequired)
            .WithMessage(_ => Problems.Format(ApiMessages.ValidationExactlyOne, "code", "recoveryCode"))
            .MaxLength("recoveryCode", RequestLimits.MaxCodeLength);
    }

    private static bool HasExactlyOneFactor(MfaVerifyRequest request) =>
        string.IsNullOrEmpty(request.Code) != string.IsNullOrEmpty(request.RecoveryCode);
}
