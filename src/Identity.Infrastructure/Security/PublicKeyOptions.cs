namespace Identity.Infrastructure.Security;

public sealed class PublicKeyOptions
{
    public string KeyId { get; set; } = string.Empty;

    public string? PublicKeyPath { get; set; }

    public string? PublicKeyPem { get; set; }
}
