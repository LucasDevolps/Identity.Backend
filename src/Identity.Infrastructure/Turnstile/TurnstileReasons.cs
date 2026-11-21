namespace Identity.Infrastructure.Turnstile;

public static class TurnstileReasons
{
    public const string Passed = "passed";
    public const string MissingInputSecret = "missing-input-secret";
    public const string InvalidInputSecret = "invalid-input-secret";
    public const string MissingInputResponse = "missing-input-response";
    public const string InvalidInputResponse = "invalid-input-response";
    public const string BadRequest = "bad-request";
    public const string TimeoutOrDuplicate = "timeout-or-duplicate";
    public const string InternalError = "internal-error";
    public const string HostnameMismatch = "hostname-mismatch";
    public const string ActionMismatch = "action-mismatch";
    public const string Replayed = "replayed";
    public const string Timeout = "timeout";
    public const string Network = "network";
    public const string InvalidResponse = "invalid-response";
    public const string ReplayStoreUnavailable = "replay-store-unavailable";
    public const string Unknown = "unknown";

    public static bool IsProviderFailure(string code) =>
        code is MissingInputSecret or InvalidInputSecret or BadRequest or InternalError;
}
