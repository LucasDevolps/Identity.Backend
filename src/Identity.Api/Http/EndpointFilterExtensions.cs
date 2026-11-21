namespace Identity.Api.Http;

public static class EndpointFilterExtensions
{
    public static RouteHandlerBuilder WithRateLimit(this RouteHandlerBuilder builder, string policy, bool partitionByUser = false) =>
        builder.AddEndpointFilter(new RateLimitFilter(policy, partitionByUser));

    public static RouteHandlerBuilder WithCsrf(this RouteHandlerBuilder builder) => builder.AddEndpointFilter<RouteHandlerBuilder, CsrfFilter>();
}
