using FluentValidation;
using Identity.Api.Http;
using Identity.Api.Resources;
using Identity.Domain.Users;

namespace Identity.Api.Validation;

public static class RequestRules
{
    public static IRuleBuilderOptions<T, string?> Required<T>(this IRuleBuilder<T, string?> rule, string field) =>
        rule.Must(value => !string.IsNullOrEmpty(value))
            .WithErrorCode(ValidationCodes.Required)
            .WithMessage(_ => Problems.Format(ApiMessages.ValidationRequired, field));

    public static IRuleBuilderOptions<T, string?> RequiredText<T>(this IRuleBuilder<T, string?> rule, string field) =>
        rule.Must(value => !string.IsNullOrWhiteSpace(value))
            .WithErrorCode(ValidationCodes.Required)
            .WithMessage(_ => Problems.Format(ApiMessages.ValidationRequired, field));

    public static IRuleBuilderOptions<T, string?> MaxLength<T>(this IRuleBuilder<T, string?> rule, string field, int maximum) =>
        rule.Must(value => value is null || value.Length <= maximum)
            .WithErrorCode(ValidationCodes.TooLong)
            .WithMessage(_ => Problems.Format(ApiMessages.ValidationTooLong, field, maximum));

    public static IRuleBuilderOptions<T, string?> TrimmedMaxLength<T>(this IRuleBuilder<T, string?> rule, string field, int maximum) =>
        rule.Must(value => value is null || value.Trim().Length <= maximum)
            .WithErrorCode(ValidationCodes.TooLong)
            .WithMessage(_ => Problems.Format(ApiMessages.ValidationTooLong, field, maximum));

    public static IRuleBuilderOptions<T, string?> ValidEmail<T>(this IRuleBuilder<T, string?> rule, string field) =>
        rule.Must(value => value is null || EmailAddress.TryCreate(value, out _))
            .WithErrorCode(ValidationCodes.InvalidEmail)
            .WithMessage(_ => Problems.Format(ApiMessages.ValidationInvalidEmail, field));
}
