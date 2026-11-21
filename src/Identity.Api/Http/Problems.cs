using Identity.Application.Common;

namespace Identity.Api.Http;

public static class Problems
{
    public static IResult Create(int status, string title, string code, IReadOnlyList<string>? details = null)
    {
        var extensions = new Dictionary<string, object?>(StringComparer.Ordinal) { ["code"] = code };
        if (details is { Count: > 0 })
        {
            extensions["errors"] = details;
        }

        return TypedResults.Problem(title: title, statusCode: status, extensions: extensions);
    }

    public static IResult InvalidCredentials() =>
        Create(StatusCodes.Status401Unauthorized, "Invalid credentials.", ErrorCodes.InvalidCredentials);

    public static IResult Validation(params string[] fields) =>
        Create(StatusCodes.Status400BadRequest, "The request is not valid.", ErrorCodes.InvalidRequest, fields);

    public static IResult FromResult(Result result) => result.Error switch
    {
        ErrorCodes.InvalidCredentials => Create(StatusCodes.Status400BadRequest, "The password or code is not valid.", result.Error),
        ErrorCodes.InvalidToken => Create(StatusCodes.Status400BadRequest, "The token is invalid or expired.", result.Error),
        ErrorCodes.InvalidCode => Create(StatusCodes.Status400BadRequest, "The code is not valid.", result.Error),
        ErrorCodes.PasswordPolicy => Create(StatusCodes.Status400BadRequest, "The new password does not meet the policy.", result.Error, result.Details),
        ErrorCodes.InvalidRequest => Create(StatusCodes.Status400BadRequest, "The request is not valid.", result.Error, result.Details),
        ErrorCodes.CannotTargetSelf => Create(StatusCodes.Status400BadRequest, "Administrators cannot apply this action to themselves.", result.Error),
        ErrorCodes.SessionInvalid => Create(StatusCodes.Status401Unauthorized, "The session is no longer valid.", result.Error),
        ErrorCodes.MfaRequiredForAdministrators => Create(StatusCodes.Status403Forbidden, "Administrators must keep MFA enabled.", result.Error),
        ErrorCodes.NotFound => Create(StatusCodes.Status404NotFound, "Not found.", result.Error),
        ErrorCodes.EmailInUse => Create(StatusCodes.Status409Conflict, "The e-mail address is already in use.", result.Error),
        ErrorCodes.LastAdministrator => Create(StatusCodes.Status409Conflict, "The last active administrator cannot be disabled.", result.Error),
        ErrorCodes.MfaAlreadyEnabled => Create(StatusCodes.Status409Conflict, "MFA is already enabled.", result.Error),
        ErrorCodes.MfaNotEnabled => Create(StatusCodes.Status409Conflict, "MFA is not enabled.", result.Error),
        ErrorCodes.MfaEnrollmentNotStarted => Create(StatusCodes.Status409Conflict, "Start the authenticator setup first.", result.Error),
        _ => Create(StatusCodes.Status409Conflict, "The request conflicts with the current state.", result.Error ?? ErrorCodes.Conflict),
    };
}
