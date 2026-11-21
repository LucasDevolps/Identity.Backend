using System.Net.Http.Headers;
using System.Text;
using Microsoft.Extensions.Options;

namespace Identity.Sample.ConsumerApi;

public sealed class IdentityProviderSettings
{
    public const string SectionName = "IdentityProvider";

    public string MetadataAddress { get; set; } = string.Empty;

    public bool RequireHttpsMetadata { get; set; } = true;

    public string Issuer { get; set; } = string.Empty;

    public string Audience { get; set; } = string.Empty;

    public string SessionValidationUrl { get; set; } = string.Empty;

    public string ClientId { get; set; } = string.Empty;

    public string ClientSecret { get; set; } = string.Empty;

    public bool IsValid() =>
        Uri.IsWellFormedUriString(MetadataAddress, UriKind.Absolute) &&
        Uri.IsWellFormedUriString(SessionValidationUrl, UriKind.Absolute) &&
        !string.IsNullOrWhiteSpace(Issuer) &&
        !string.IsNullOrWhiteSpace(Audience) &&
        !string.IsNullOrWhiteSpace(ClientId) &&
        !string.IsNullOrWhiteSpace(ClientSecret);
}

public enum SessionCheck
{
    Active,
    Inactive,
    Unavailable,
}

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

    private sealed record SessionValidation(bool Active);
}

public sealed class RequireActiveSessionFilter(IdentitySessionClient sessions) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var header = context.HttpContext.Request.Headers.Authorization.ToString();
        var token = header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? header["Bearer ".Length..].Trim() : string.Empty;
        return await sessions.CheckAsync(token, context.HttpContext.RequestAborted) switch
        {
            SessionCheck.Active => await next(context),
            SessionCheck.Inactive => TypedResults.Problem(title: "The session is no longer active.", statusCode: StatusCodes.Status401Unauthorized),
            _ => TypedResults.Problem(title: "The identity service could not confirm the session.", statusCode: StatusCodes.Status503ServiceUnavailable),
        };
    }
}
