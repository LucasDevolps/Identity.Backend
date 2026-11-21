using Identity.Api.Resources;
using Identity.Application.Localization;

namespace Identity.Api.Cli;

public static class HealthProbeCommand
{
    public static async Task<int> RunAsync(IConfiguration configuration, TextWriter output, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(output);
        var url = configuration["HealthProbe:Url"] ?? "http://127.0.0.1:8081/health/ready";
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
        try
        {
            using var response = await client.GetAsync(new Uri(url), cancellationToken);
            await output.WriteLineAsync($"{(int)response.StatusCode}");
            return response.IsSuccessStatusCode ? 0 : 1;
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException)
        {
            await output.WriteLineAsync(OperatorLocale.FromName(configuration[OperatorLocale.ConfigurationKey]).Format(ApiMessages.ResourceManager, nameof(ApiMessages.CliHealthUnreachable), exception.GetType().Name));
            return 1;
        }
    }
}
