namespace Identity.Infrastructure.Security;

public sealed class DeploymentOptions
{
    public const string SectionName = "Deployment";

    public string Id { get; set; } = string.Empty;
}
