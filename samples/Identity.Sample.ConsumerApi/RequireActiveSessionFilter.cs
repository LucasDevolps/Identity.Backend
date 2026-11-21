namespace Identity.Sample.ConsumerApi;

public sealed class RequireActiveSessionFilter(IdentitySessionClient sessions) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var header = context.HttpContext.Request.Headers.Authorization.ToString();
        var token = header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? header["Bearer ".Length..].Trim() : string.Empty;
        return await sessions.CheckAsync(token, context.HttpContext.RequestAborted) switch
        {
            SessionCheck.Active => await next(context),
            SessionCheck.Inactive => TypedResults.Problem(title: "The session is no longer active.", statusCode: StatusCodes.Status401Unauthorized),
            _ => TypedResults.Problem(title: "The identity service could not confirm the session.", statusCode: StatusCodes.Status503ServiceUnavailable),
        };
    }
}
