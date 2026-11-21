using FluentValidation;
using Identity.Api.Http;

namespace Identity.Api.Validation;

public sealed class CodeRequestValidator : AbstractValidator<CodeRequest>
{
    public CodeRequestValidator() =>
        RuleFor(request => request.Code).Cascade(CascadeMode.Stop).Required("code").MaxLength("code", RequestLimits.MaxCodeLength);
}
