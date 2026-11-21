namespace Identity.Api.Hosting;

public sealed class ServiceClientSettings
{
    public string Id { get; set; } = string.Empty;

    public string SecretSha256 { get; set; } = string.Empty;
}
