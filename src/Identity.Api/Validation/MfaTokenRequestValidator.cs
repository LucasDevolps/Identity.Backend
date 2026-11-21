using FluentValidation;
using Identity.Api.Http;

namespace Identity.Api.Validation;

public sealed class MfaTokenRequestValidator : AbstractValidator<MfaTokenRequest>
{
    public MfaTokenRequestValidator() =>
        RuleFor(request => request.MfaToken).Cascade(CascadeMode.Stop).Required("mfaToken").MaxLength("mfaToken", RequestLimits.MaxCodeLength);
}
