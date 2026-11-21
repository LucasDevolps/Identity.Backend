namespace Identity.Infrastructure.Turnstile;

public sealed class TurnstileOptions
{
    public const string SectionName = "Turnstile";
    public const string DefaultSiteverifyUrl = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
    public static readonly TimeSpan ReplayWindow = TimeSpan.FromMinutes(10);

    public bool Enabled { get; set; } = true;

    public string? SecretKey { get; set; }

    public string? SecretKeyPath { get; set; }

    public string SiteverifyUrl { get; set; } = DefaultSiteverifyUrl;

    public int TimeoutSeconds { get; set; } = 5;

    public string? ExpectedAction { get; set; } = "login";

    public List<string> ExpectedHostnames { get; set; } = [];

    public bool AllowTestKeys { get; set; }

    public string? ResolveSecret()
    {
        if (!string.IsNullOrWhiteSpace(SecretKey))
        {
            return SecretKey.Trim();
        }

        if (string.IsNullOrWhiteSpace(SecretKeyPath) || !File.Exists(SecretKeyPath))
        {
            return null;
        }

        var value = File.ReadAllText(SecretKeyPath).Trim();
        return value.Length == 0 ? null : value;
    }
}
