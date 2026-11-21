using Identity.Api.Resources;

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
                error = ApiMessages.OptionsCookieNamesRequired;
                return false;
            }

            if (name.StartsWith("__Host-", StringComparison.Ordinal) && (Path != "/" || !string.IsNullOrEmpty(Domain)))
            {
                error = ApiMessages.OptionsCookieHostPrefix;
                return false;
            }
        }

        if (SameSite == SameSiteMode.None || SameSite == SameSiteMode.Unspecified)
        {
            error = ApiMessages.OptionsCookieSameSite;
            return false;
        }

        error = string.Empty;
        return true;
    }
}
