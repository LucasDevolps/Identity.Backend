using Microsoft.AspNetCore.Antiforgery;

namespace Identity.Api.Http;

public sealed class CsrfFilter(IAntiforgery antiforgery) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        try
        {
            await antiforgery.ValidateRequestAsync(context.HttpContext);
        }
        catch (AntiforgeryValidationException)
        {
            return Problems.Create(StatusCodes.Status400BadRequest, "CSRF validation failed.", "csrf_invalid");
        }

        return await next(context);
    }
}
