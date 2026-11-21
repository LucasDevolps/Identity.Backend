using Identity.Api.Http;
using Identity.Api.Resources;
using Identity.Application.Common;
using Microsoft.AspNetCore.Http.Features;

namespace Identity.Api.Hosting;

public static class ProblemDetailsLocalization
{
    public static void Apply(ProblemDetailsContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var problem = context.ProblemDetails;
        if (problem.Extensions.ContainsKey(Problems.CodeExtension))
        {
            return;
        }

        var (title, code) = problem.Status switch
        {
            StatusCodes.Status400BadRequest => (ApiMessages.ProblemInvalidRequest, ErrorCodes.InvalidRequest),
            StatusCodes.Status401Unauthorized => (ApiMessages.ProblemUnauthorized, ErrorCodes.Unauthorized),
            StatusCodes.Status403Forbidden => (ApiMessages.ProblemForbidden, ErrorCodes.Forbidden),
            StatusCodes.Status404NotFound => (ApiMessages.ProblemNotFound, ErrorCodes.NotFound),
            StatusCodes.Status405MethodNotAllowed => (ApiMessages.ProblemMethodNotAllowed, ErrorCodes.MethodNotAllowed),
            StatusCodes.Status415UnsupportedMediaType => (ApiMessages.ProblemUnsupportedMediaType, ErrorCodes.UnsupportedMediaType),
            >= StatusCodes.Status500InternalServerError => (ApiMessages.ProblemInternalError, ErrorCodes.InternalError),
            _ => (ApiMessages.ProblemGeneric, ErrorCodes.Error),
        };
        problem.Title = title;
        problem.Detail = null;
        problem.Extensions[Problems.CodeExtension] = code;
        if (context.HttpContext.Features.Get<IHttpActivityFeature>()?.Activity is { } activity)
        {
            problem.Extensions["traceId"] = activity.TraceId.ToHexString();
        }
    }
}
