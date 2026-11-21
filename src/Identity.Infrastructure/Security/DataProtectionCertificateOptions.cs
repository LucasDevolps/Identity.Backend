namespace Identity.Infrastructure.Security;

public sealed class DataProtectionCertificateOptions
{
    public const string SectionName = "DataProtection";

    public string? CertificatePath { get; set; }

    public string? CertificatePassword { get; set; }

    public bool RequireCertificate { get; set; }
}
