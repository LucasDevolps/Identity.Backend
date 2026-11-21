using Identity.Api.Hosting;
using Identity.Infrastructure.Security;
using Microsoft.Extensions.Options;

namespace Identity.Api.Endpoints;

public static class WellKnownEndpoints
{
    public const string JwksPath = "/.well-known/jwks.json";
    public const string ConfigurationPath = "/.well-known/identity-configuration";

    public static IEndpointRouteBuilder MapWellKnownEndpoints(this IEndpointRouteBuilder routes)
    {
        var group = routes.MapGroup("/.well-known").WithTags("Discovery");
        group.MapGet("/jwks.json", (SigningKeyStore keys) => TypedResults.Ok(new { keys = keys.PublicJsonWebKeys }));
        group.MapGet("/identity-configuration", (HttpContext http, IOptions<JwtOptions> jwt, IOptions<WellKnownSettings> wellKnown) =>
            TypedResults.Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["issuer"] = jwt.Value.Issuer,
                ["jwks_uri"] = wellKnown.Value.JwksUri is { Length: > 0 } configured
                    ? configured
                    : $"{http.Request.Scheme}://{http.Request.Host}{http.Request.PathBase}{JwksPath}",
            }));
        return routes;
    }
}
