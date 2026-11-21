using System.Net.Http.Json;
using System.Text.Json;
using Identity.Application.Localization;
using Identity.Infrastructure.Resources;
using Identity.Infrastructure.Telemetry;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace Identity.Infrastructure.Turnstile;

public sealed class TurnstileVerifier(
    HttpClient http,
    IOptions<TurnstileOptions> options,
    TurnstileReplayGuard replayGuard,
    IdentityTelemetry telemetry,
    OperatorLocale locale,
    ILogger<TurnstileVerifier> logger) : ITurnstileVerifier
{
    public async Task<TurnstileVerification> VerifyAsync(string token, string? remoteIp, CancellationToken cancellationToken)
    {
        var settings = options.Value;
        var secret = settings.ResolveSecret();
        if (secret is null)
        {
            return Record(TurnstileVerification.Unavailable(TurnstileReasons.MissingInputSecret));
        }

        var testSecret = TurnstileTestKeys.IsTestSecret(secret);
        var verification = await SiteverifyAsync(settings, secret, token, remoteIp, testSecret, cancellationToken);
        if (verification.Outcome != TurnstileOutcome.Passed || testSecret)
        {
            return Record(verification);
        }

        try
        {
            return Record(await replayGuard.TryConsumeAsync(token, cancellationToken)
                ? verification
                : TurnstileVerification.Rejected(TurnstileReasons.Replayed));
        }
        catch (Exception exception) when (exception is RedisException or TimeoutException or ObjectDisposedException)
        {
            return Record(TurnstileVerification.Unavailable(TurnstileReasons.ReplayStoreUnavailable));
        }
    }

    private async Task<TurnstileVerification> SiteverifyAsync(TurnstileOptions settings, string secret, string token, string? remoteIp, bool testSecret, CancellationToken cancellationToken)
    {
        var form = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["secret"] = secret,
            ["response"] = token,
            ["idempotency_key"] = Guid.NewGuid().ToString(),
        };
        if (!string.IsNullOrEmpty(remoteIp))
        {
            form["remoteip"] = remoteIp;
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(settings.TimeoutSeconds));
        SiteverifyResponse? body;
        try
        {
            using var content = new FormUrlEncodedContent(form);
            using var response = await http.PostAsync(new Uri(settings.SiteverifyUrl), content, timeout.Token);
            if (!response.IsSuccessStatusCode)
            {
                return TurnstileVerification.Unavailable($"http-{(int)response.StatusCode}");
            }

            body = await response.Content.ReadFromJsonAsync<SiteverifyResponse>(timeout.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return TurnstileVerification.Unavailable(TurnstileReasons.Timeout);
        }
        catch (HttpRequestException)
        {
            return TurnstileVerification.Unavailable(TurnstileReasons.Network);
        }
        catch (Exception exception) when (exception is JsonException or NotSupportedException)
        {
            return TurnstileVerification.Unavailable(TurnstileReasons.InvalidResponse);
        }

        if (body is null)
        {
            return TurnstileVerification.Unavailable(TurnstileReasons.InvalidResponse);
        }

        if (!body.Success)
        {
            var codes = body.ErrorCodes ?? [];
            var providerFailure = codes.FirstOrDefault(TurnstileReasons.IsProviderFailure);
            return providerFailure is not null
                ? TurnstileVerification.Unavailable(providerFailure)
                : TurnstileVerification.Rejected(codes.Count > 0 ? codes[0] : TurnstileReasons.Unknown);
        }

        if (testSecret)
        {
            return TurnstileVerification.Passed();
        }

        if (settings.ExpectedHostnames.Count > 0 && !settings.ExpectedHostnames.Contains(body.Hostname ?? string.Empty, StringComparer.OrdinalIgnoreCase))
        {
            return TurnstileVerification.Rejected(TurnstileReasons.HostnameMismatch);
        }

        if (!string.IsNullOrWhiteSpace(settings.ExpectedAction) && !string.Equals(settings.ExpectedAction, body.Action, StringComparison.Ordinal))
        {
            return TurnstileVerification.Rejected(TurnstileReasons.ActionMismatch);
        }

        return TurnstileVerification.Passed();
    }

    private TurnstileVerification Record(TurnstileVerification verification)
    {
        telemetry.TurnstileVerified(verification.Outcome, verification.Reason);
        switch (verification.Outcome)
        {
            case TurnstileOutcome.Rejected:
                logger.LogOperator(locale, LogLevel.Information, InfrastructureMessages.ResourceManager, nameof(InfrastructureMessages.LogTurnstileRejected), verification.Reason);
                break;
            case TurnstileOutcome.Unavailable:
                logger.LogOperator(locale, LogLevel.Warning, InfrastructureMessages.ResourceManager, nameof(InfrastructureMessages.LogTurnstileUnavailable), verification.Reason);
                break;
        }

        return verification;
    }
}
