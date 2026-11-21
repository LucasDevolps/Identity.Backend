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
