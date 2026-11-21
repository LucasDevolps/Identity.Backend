using System.Net.Http.Headers;
using System.Text;
using Microsoft.Extensions.Options;

namespace Identity.Sample.ConsumerApi;

public sealed class IdentitySessionClient(HttpClient http, IOptions<IdentityProviderSettings> options)
{
    public async Task<SessionCheck> CheckAsync(string accessToken, CancellationToken cancellationToken)
    {
        var settings = options.Value;
        using var request = new HttpRequestMessage(HttpMethod.Post, settings.SessionValidationUrl)
        {
            Content = JsonContent.Create(new { accessToken }),
        };
        var credentials = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{settings.ClientId}:{settings.ClientSecret}"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", credentials);
        try
        {
            using var response = await http.SendAsync(request, cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                return SessionCheck.Unavailable;
            }

            var body = await response.Content.ReadFromJsonAsync<SessionValidation>(cancellationToken);
            return body?.Active == true ? SessionCheck.Active : SessionCheck.Inactive;
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException)
        {
            return SessionCheck.Unavailable;
        }
    }
}
