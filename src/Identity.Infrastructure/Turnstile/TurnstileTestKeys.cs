namespace Identity.Infrastructure.Turnstile;

public static class TurnstileTestKeys
{
    public const string AlwaysPassesSecret = "1x0000000000000000000000000000000AA";
    public const string AlwaysFailsSecret = "2x0000000000000000000000000000000AA";
    public const string AlreadySpentSecret = "3x0000000000000000000000000000000AA";
    public const string AlwaysPassesSiteKey = "1x00000000000000000000AA";
    public const string DummyToken = "XXXX.DUMMY.TOKEN.XXXX";

    public static bool IsTestSecret(string? secret) =>
        secret is AlwaysPassesSecret or AlwaysFailsSecret or AlreadySpentSecret;
}
