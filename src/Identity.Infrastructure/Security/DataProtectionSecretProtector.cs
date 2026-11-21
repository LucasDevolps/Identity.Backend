using Identity.Application.Abstractions;
using Microsoft.AspNetCore.DataProtection;

namespace Identity.Infrastructure.Security;

public sealed class DataProtectionSecretProtector(IDataProtectionProvider provider) : ISecretProtector
{
    public const string Purpose = "Identity.Mfa.TotpSecret.v1";

    private readonly IDataProtector _protector = provider.CreateProtector(Purpose);

    public string Protect(byte[] secret) => Convert.ToBase64String(_protector.Protect(secret));

    public byte[] Unprotect(string protectedSecret) => _protector.Unprotect(Convert.FromBase64String(protectedSecret));
}

public sealed class DeploymentOptions
{
    public const string SectionName = "Deployment";

    public string Id { get; set; } = string.Empty;
}

public sealed class DataProtectionCertificateOptions
{
    public const string SectionName = "DataProtection";

    public string? CertificatePath { get; set; }

    public string? CertificatePassword { get; set; }

    public bool RequireCertificate { get; set; }
}
