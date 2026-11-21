namespace Identity.Api.Hosting;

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
