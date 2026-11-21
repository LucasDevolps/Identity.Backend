namespace Identity.Sample.ConsumerApi;

public sealed class DemoSettings
{
    public const string SectionName = "Demo";

    public string TurnstileSiteKey { get; set; } = string.Empty;

    public string TurnstileAction { get; set; } = "login";

    public bool IsConfigured() => !string.IsNullOrWhiteSpace(TurnstileSiteKey) && !string.IsNullOrWhiteSpace(TurnstileAction);
}
