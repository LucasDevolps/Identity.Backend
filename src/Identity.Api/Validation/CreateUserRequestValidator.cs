using FluentValidation;
using Identity.Api.Http;

namespace Identity.Api.Validation;

public sealed class CreateUserRequestValidator : AbstractValidator<CreateUserRequest>
{
    public CreateUserRequestValidator()
    {
        RuleFor(request => request.Email).Cascade(CascadeMode.Stop)
            .Required("email")
            .MaxLength("email", RequestLimits.MaxEmailLength)
            .ValidEmail("email");
        RuleFor(request => request.DisplayName).Cascade(CascadeMode.Stop)
            .RequiredText("displayName")
            .TrimmedMaxLength("displayName", RequestLimits.MaxDisplayNameLength);
    }
}
