namespace Identity.Application.Services;

public sealed record TotpEnrollmentSecret(string Secret, string ProvisioningUri);
