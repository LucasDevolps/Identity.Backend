using System.Globalization;
using Identity.Api.Resources;
using Identity.Application.Common;
using Identity.Application.Security;

namespace Identity.Api.Http;

public static class Problems
{
    public const string CodeExtension = "code";
    public const string ErrorsExtension = "errors";
    public const string FieldErrorsExtension = "fieldErrors";
    public const string PasswordField = "newPassword";

    public static IResult Create(int status, string title, string code, IReadOnlyList<string>? errors = null, IReadOnlyList<FieldError>? fieldErrors = null)
    {
        var extensions = new Dictionary<string, object?>(StringComparer.Ordinal) { [CodeExtension] = code };
        if (errors is { Count: > 0 })
        {
            extensions[ErrorsExtension] = errors;
        }

        if (fieldErrors is { Count: > 0 })
        {
            extensions[FieldErrorsExtension] = fieldErrors;
        }

        return TypedResults.Problem(title: title, statusCode: status, extensions: extensions);
    }

    public static IResult InvalidCredentials() =>
        Create(StatusCodes.Status401Unauthorized, ApiMessages.ProblemInvalidCredentials, ErrorCodes.InvalidCredentials);

    public static IResult NotFound() =>
        Create(StatusCodes.Status404NotFound, ApiMessages.ProblemNotFound, ErrorCodes.NotFound);

    public static IResult Validation(IReadOnlyList<FieldError> fieldErrors)
    {
        ArgumentNullException.ThrowIfNull(fieldErrors);
        var fields = fieldErrors.Select(error => error.Field).Distinct(StringComparer.Ordinal).ToList();
        return Create(StatusCodes.Status400BadRequest, ApiMessages.ProblemInvalidRequest, ErrorCodes.InvalidRequest, fields, fieldErrors);
    }

    public static IResult Validation(params string[] fields) =>
        Validation(fields.Select(field => new FieldError(field, ValidationCodes.Required, Format(ApiMessages.ValidationRequired, field))).ToList());

    public static IResult FromResult(Result result, PasswordPolicyOptions? passwordPolicy = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        return result.Error switch
        {
            ErrorCodes.InvalidCredentials => Create(StatusCodes.Status400BadRequest, ApiMessages.ProblemInvalidPasswordOrCode, result.Error),
            ErrorCodes.InvalidToken => Create(StatusCodes.Status400BadRequest, ApiMessages.ProblemInvalidToken, result.Error),
            ErrorCodes.InvalidCode => Create(StatusCodes.Status400BadRequest, ApiMessages.ProblemInvalidCode, result.Error),
            ErrorCodes.PasswordPolicy => Create(StatusCodes.Status400BadRequest, ApiMessages.ProblemPasswordPolicy, result.Error, result.Details, PasswordPolicyErrors(result.Details, passwordPolicy ?? new PasswordPolicyOptions())),
            ErrorCodes.InvalidRequest => Create(StatusCodes.Status400BadRequest, ApiMessages.ProblemInvalidRequest, result.Error, result.Details),
            ErrorCodes.CannotTargetSelf => Create(StatusCodes.Status400BadRequest, ApiMessages.ProblemCannotTargetSelf, result.Error),
            ErrorCodes.SessionInvalid => Create(StatusCodes.Status401Unauthorized, ApiMessages.ProblemSessionInvalid, result.Error),
            ErrorCodes.MfaRequiredForAdministrators => Create(StatusCodes.Status403Forbidden, ApiMessages.ProblemMfaRequiredForAdministrators, result.Error),
            ErrorCodes.NotFound => NotFound(),
            ErrorCodes.EmailInUse => Create(StatusCodes.Status409Conflict, ApiMessages.ProblemEmailInUse, result.Error),
            ErrorCodes.LastAdministrator => Create(StatusCodes.Status409Conflict, ApiMessages.ProblemLastAdministrator, result.Error),
            ErrorCodes.MfaAlreadyEnabled => Create(StatusCodes.Status409Conflict, ApiMessages.ProblemMfaAlreadyEnabled, result.Error),
            ErrorCodes.MfaNotEnabled => Create(StatusCodes.Status409Conflict, ApiMessages.ProblemMfaNotEnabled, result.Error),
            ErrorCodes.MfaEnrollmentNotStarted => Create(StatusCodes.Status409Conflict, ApiMessages.ProblemMfaEnrollmentNotStarted, result.Error),
            _ => Create(StatusCodes.Status409Conflict, ApiMessages.ProblemConflict, result.Error ?? ErrorCodes.Conflict),
        };
    }

    public static string Format(string template, params object?[] arguments) => string.Format(CultureInfo.CurrentCulture, template, arguments);

    private static List<FieldError> PasswordPolicyErrors(IReadOnlyList<string> codes, PasswordPolicyOptions policy) =>
        codes.Select(code => new FieldError(PasswordField, code, code switch
        {
            PasswordPolicy.Required => ApiMessages.PasswordRequired,
            PasswordPolicy.TooShort => Format(ApiMessages.PasswordTooShort, policy.MinLength),
            PasswordPolicy.TooLong => Format(ApiMessages.PasswordTooLong, policy.MaxLength),
            PasswordPolicy.TooSimple => ApiMessages.PasswordTooSimple,
            PasswordPolicy.Common => ApiMessages.PasswordCommon,
            PasswordPolicy.ContainsEmail => ApiMessages.PasswordContainsEmail,
            PasswordPolicy.Unchanged => ApiMessages.PasswordUnchanged,
            _ => ApiMessages.PasswordInvalid,
        })).ToList();
}
