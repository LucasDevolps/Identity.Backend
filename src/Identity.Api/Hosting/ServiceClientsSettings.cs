namespace Identity.Api.Hosting;

public sealed class ServiceClientsSettings
{
    public const string SectionName = "ServiceClients";

    public List<ServiceClientSettings> Clients { get; set; } = [];
}
