namespace Identity.Api.Hosting;

public sealed class CookieSettings
{
    public const string SectionName = "Cookies";

    public string RefreshTokenName { get; set; } = "__Host-identity-refresh";

    public string CsrfName { get; set; } = "__Host-identity-csrf";

    public SameSiteMode SameSite { get; set; } = SameSiteMode.Strict;

    public string Path { get; set; } = "/";

    public string? Domain { get; set; }

    public bool IsValid(out string error)
    {
        foreach (var name in new[] { RefreshTokenName, CsrfName })
        {
            if (string.IsNullOrWhiteSpace(name))
            {
                error = "Cookie names are required.";
                return false;
            }

            if (name.StartsWith("__Host-", StringComparison.Ordinal) && (Path != "/" || !string.IsNullOrEmpty(Domain)))
            {
                error = "__Host- cookies require Path=/ and no Domain.";
                return false;
            }
        }

        if (SameSite == SameSiteMode.None || SameSite == SameSiteMode.Unspecified)
        {
            error = "Cookies:SameSite must be Strict or Lax.";
            return false;
        }

        error = string.Empty;
        return true;
    }
}

public sealed class CorsSettings
{
    public const string SectionName = "Cors";
    public const string PolicyName = "IdentityClients";

    public List<string> AllowedOrigins { get; set; } = [];

    public bool IsValid() => AllowedOrigins.All(origin =>
        Uri.TryCreate(origin, UriKind.Absolute, out var uri) &&
        uri.Scheme is "https" or "http" &&
        uri.AbsolutePath == "/" &&
        string.IsNullOrEmpty(uri.Query) &&
        !origin.Contains('*', StringComparison.Ordinal) &&
        !origin.EndsWith('/'));
}

public sealed class ReverseProxySettings
{
    public const string SectionName = "ReverseProxy";

    public List<string> KnownProxies { get; set; } = [];

    public List<string> KnownNetworks { get; set; } = [];

    public int ForwardLimit { get; set; } = 1;
}

public sealed class ServiceClientSettings
{
    public string Id { get; set; } = string.Empty;

    public string SecretSha256 { get; set; } = string.Empty;
}

public sealed class ServiceClientsSettings
{
    public const string SectionName = "ServiceClients";

    public List<ServiceClientSettings> Clients { get; set; } = [];
}

public sealed class InternalEndpointsSettings
{
    public const string SectionName = "InternalEndpoints";

    public string? RequiredHost { get; set; } = "*:8081";
}

public sealed class WellKnownSettings
{
    public const string SectionName = "WellKnown";

    public string? JwksUri { get; set; }
}
