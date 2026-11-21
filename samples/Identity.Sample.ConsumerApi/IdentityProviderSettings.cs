namespace Identity.Sample.ConsumerApi;

public sealed class IdentityProviderSettings
{
    public const string SectionName = "IdentityProvider";

    public string MetadataAddress { get; set; } = string.Empty;

    public bool RequireHttpsMetadata { get; set; } = true;

    public string Issuer { get; set; } = string.Empty;

    public string Audience { get; set; } = string.Empty;

    public string SessionValidationUrl { get; set; } = string.Empty;

    public string ClientId { get; set; } = string.Empty;

    public string ClientSecret { get; set; } = string.Empty;

    public bool IsValid() =>
        Uri.IsWellFormedUriString(MetadataAddress, UriKind.Absolute) &&
        Uri.IsWellFormedUriString(SessionValidationUrl, UriKind.Absolute) &&
        !string.IsNullOrWhiteSpace(Issuer) &&
        !string.IsNullOrWhiteSpace(Audience) &&
        !string.IsNullOrWhiteSpace(ClientId) &&
        !string.IsNullOrWhiteSpace(ClientSecret);
}
