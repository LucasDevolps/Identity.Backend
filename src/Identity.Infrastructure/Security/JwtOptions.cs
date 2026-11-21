namespace Identity.Infrastructure.Security;

public sealed class JwtOptions
{
    public const string SectionName = "Jwt";
    public const string AccessTokenType = "at+jwt";

    public string Issuer { get; set; } = string.Empty;

    public List<string> Audiences { get; set; } = [];

    public int AccessTokenMinutes { get; set; } = 10;

    public int ClockSkewSeconds { get; set; } = 30;

    public SigningKeyOptions SigningKey { get; set; } = new();

    public List<PublicKeyOptions> AdditionalPublicKeys { get; set; } = [];
}

public sealed class SigningKeyOptions
{
    public string KeyId { get; set; } = string.Empty;

    public string? PrivateKeyPath { get; set; }

    public string? PrivateKeyPem { get; set; }
}

public sealed class PublicKeyOptions
{
    public string KeyId { get; set; } = string.Empty;

    public string? PublicKeyPath { get; set; }

    public string? PublicKeyPem { get; set; }
}
