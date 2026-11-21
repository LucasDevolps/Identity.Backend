namespace Identity.Api.Hosting;

public sealed class ReverseProxySettings
{
    public const string SectionName = "ReverseProxy";

    public List<string> KnownProxies { get; set; } = [];

    public List<string> KnownNetworks { get; set; } = [];

    public int ForwardLimit { get; set; } = 1;
}
