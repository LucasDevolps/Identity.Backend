using System.Collections.Concurrent;
using System.Net;
using System.Text;

namespace Identity.IntegrationTests.Infrastructure;

public sealed class FakeSiteverify : HttpMessageHandler
{
    public const string Secret = "integration-turnstile-secret";
    public const string Hostname = "app.test";
    public const string Action = "login";

    public ConcurrentQueue<SiteverifyCall> Calls { get; } = new();

    public static string Valid() => Token("valid");

    public static string Token(string behavior) => $"{behavior}.{Guid.NewGuid():N}";

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var form = (await request.Content!.ReadAsStringAsync(cancellationToken))
            .Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(pair => pair.Split('=', 2))
            .ToDictionary(pair => WebUtility.UrlDecode(pair[0]), pair => WebUtility.UrlDecode(pair[1]), StringComparer.Ordinal);
        var call = new SiteverifyCall(
            request.RequestUri!,
            request.Content.Headers.ContentType?.MediaType,
            form.GetValueOrDefault("secret"),
            form.GetValueOrDefault("response"),
            form.GetValueOrDefault("remoteip"),
            form.GetValueOrDefault("idempotency_key"));
        Calls.Enqueue(call);
        var behavior = call.Response?.Split('.')[0];
        if (call.Secret != Secret)
        {
            return Json("""{"success":false,"error-codes":["invalid-input-secret"]}""");
        }

        switch (behavior)
        {
            case "valid":
                return Json($$"""{"success":true,"challenge_ts":"2026-11-21T10:00:00.000Z","hostname":"{{Hostname}}","error-codes":[],"action":"{{Action}}"}""");
            case "wrong-host":
                return Json($$"""{"success":true,"hostname":"evil.test","error-codes":[],"action":"{{Action}}"}""");
            case "wrong-action":
                return Json($$"""{"success":true,"hostname":"{{Hostname}}","error-codes":[],"action":"signup"}""");
            case "expired":
                return Json("""{"success":false,"error-codes":["timeout-or-duplicate"]}""");
            case "provider-error":
                return Json("""{"success":false,"error-codes":["internal-error"]}""");
            case "http-500":
                return new HttpResponseMessage(HttpStatusCode.InternalServerError);
            case "garbage":
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("<html>", Encoding.UTF8, "text/html") };
            case "network":
                throw new HttpRequestException("siteverify unreachable");
            case "slow":
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                return Json("""{"success":true}""");
            default:
                return Json("""{"success":false,"error-codes":["invalid-input-response"]}""");
        }
    }

    private static HttpResponseMessage Json(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
}
