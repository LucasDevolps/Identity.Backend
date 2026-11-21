namespace Identity.Infrastructure.Security;

public sealed class SigningKeyOptions
{
    public string KeyId { get; set; } = string.Empty;

    public string? PrivateKeyPath { get; set; }

    public string? PrivateKeyPem { get; set; }
}
