namespace Identity.Api.Hosting;

public sealed class InternalEndpointsSettings
{
    public const string SectionName = "InternalEndpoints";

    public string? RequiredHost { get; set; } = "*:8081";
}
