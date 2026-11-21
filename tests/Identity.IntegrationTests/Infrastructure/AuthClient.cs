using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;

namespace Identity.IntegrationTests.Infrastructure;

public sealed class AuthClient(HttpClient http)
{
    public const string RefreshCookieName = "__Host-identity-refresh";
    public const string CsrfCookieName = "__Host-identity-csrf";

    public HttpClient Http { get; } = http;

    public string? RefreshToken { get; set; }

    public string? AccessToken { get; set; }

    public string? RemoteIp { get; set; }

    public string? ForwardedFor { get; set; }

    public string? AcceptLanguage { get; set; }

    public async Task<(string Cookie, string Token)> CsrfAsync()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/auth/csrf");
        ApplyNetwork(request);
        using var response = await Http.SendAsync(request);
        response.EnsureSuccessStatusCode();
        var cookie = response.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith(CsrfCookieName + "=", StringComparison.Ordinal)).Split(';')[0];
        var token = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("csrfToken").GetString()!;
        return (cookie, token);
    }

    public async Task<HttpResponseMessage> PostWithCsrfAsync(string path, object? body = null, bool sendRefreshCookie = true)
    {
        var (cookie, token) = await CsrfAsync();
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = JsonContent.Create(body ?? new { }) };
        request.Headers.Add("Cookie", sendRefreshCookie && RefreshToken is not null ? $"{cookie}; {RefreshCookieName}={RefreshToken}" : cookie);
        request.Headers.Add("X-CSRF-TOKEN", token);
        ApplyNetwork(request);
        var response = await Http.SendAsync(request);
        await CaptureAsync(response);
        return response;
    }

    public async Task<HttpResponseMessage> PostWithoutCsrfAsync(string path, object? body = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = JsonContent.Create(body ?? new { }) };
        if (RefreshToken is not null)
        {
            request.Headers.Add("Cookie", $"{RefreshCookieName}={RefreshToken}");
        }

        ApplyNetwork(request);
        return await Http.SendAsync(request);
    }

    public Task<HttpResponseMessage> LoginAsync(string email, string password, string? turnstileToken = null) =>
        PostWithCsrfAsync("/api/auth/login", new { email, password, turnstileToken = turnstileToken ?? FakeSiteverify.Valid() });

    public Task<HttpResponseMessage> RefreshAsync() => PostWithCsrfAsync("/api/auth/refresh");

    public Task<HttpResponseMessage> LogoutAsync() => PostWithCsrfAsync("/api/auth/logout");

    public async Task<HttpResponseMessage> GetAsync(string path, string? bearer = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        Authorize(request, bearer);
        ApplyNetwork(request);
        return await Http.SendAsync(request);
    }

    public async Task<HttpResponseMessage> PostJsonAsync(string path, object? body = null, string? bearer = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = JsonContent.Create(body ?? new { }) };
        Authorize(request, bearer);
        ApplyNetwork(request);
        var response = await Http.SendAsync(request);
        await CaptureAsync(response);
        return response;
    }

    public async Task<HttpResponseMessage> PostRawJsonAsync(string path, string json)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json") };
        ApplyNetwork(request);
        return await Http.SendAsync(request);
    }

    public static async Task<JsonElement> JsonAsync(HttpResponseMessage response)
    {
        await response.Content.LoadIntoBufferAsync();
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return document.RootElement.Clone();
    }

    public static async Task<string> ProblemShapeAsync(HttpResponseMessage response)
    {
        var json = await JsonAsync(response);
        return $"{(int)response.StatusCode}|{json.GetProperty("title").GetString()}|{json.GetProperty("code").GetString()}";
    }

    public static string? SetCookie(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues("Set-Cookie", out var values) ? values.FirstOrDefault(v => v.StartsWith(name + "=", StringComparison.Ordinal)) : null;

    private void Authorize(HttpRequestMessage request, string? bearer)
    {
        var token = bearer ?? AccessToken;
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }
    }

    private void ApplyNetwork(HttpRequestMessage request)
    {
        if (RemoteIp is not null)
        {
            request.Headers.Add(IdentityApiFactory.RemoteIpHeader, RemoteIp);
        }

        if (ForwardedFor is not null)
        {
            request.Headers.Add("X-Forwarded-For", ForwardedFor);
        }

        if (AcceptLanguage is not null)
        {
            request.Headers.TryAddWithoutValidation("Accept-Language", AcceptLanguage);
        }
    }

    private async Task CaptureAsync(HttpResponseMessage response)
    {
        var cookie = SetCookie(response, RefreshCookieName);
        if (cookie is not null)
        {
            var value = cookie.Split(';')[0][(RefreshCookieName.Length + 1)..];
            RefreshToken = string.IsNullOrEmpty(value) ? null : value;
        }

        if (response.StatusCode == HttpStatusCode.OK && response.Content.Headers.ContentType?.MediaType == "application/json")
        {
            var json = await JsonAsync(response);
            if (json.ValueKind == JsonValueKind.Object && json.TryGetProperty("accessToken", out var access))
            {
                AccessToken = access.GetString();
            }
        }
    }
}
