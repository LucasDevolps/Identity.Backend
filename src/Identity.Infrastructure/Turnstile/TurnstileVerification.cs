namespace Identity.Infrastructure.Turnstile;

public sealed record TurnstileVerification(TurnstileOutcome Outcome, string Reason)
{
    public static TurnstileVerification Passed() => new(TurnstileOutcome.Passed, TurnstileReasons.Passed);

    public static TurnstileVerification Rejected(string reason) => new(TurnstileOutcome.Rejected, reason);

    public static TurnstileVerification Unavailable(string reason) => new(TurnstileOutcome.Unavailable, reason);
}
