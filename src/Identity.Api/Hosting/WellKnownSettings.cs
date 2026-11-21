namespace Identity.Api.Hosting;

public sealed class WellKnownSettings
{
    public const string SectionName = "WellKnown";

    public string? JwksUri { get; set; }
}
