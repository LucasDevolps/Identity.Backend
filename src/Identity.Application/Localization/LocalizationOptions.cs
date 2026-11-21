namespace Identity.Application.Localization;

public sealed class LocalizationOptions
{
    public const string SectionName = "Localization";

    public string DefaultCulture { get; set; } = SupportedCultures.Default;

    public bool IsValid() => SupportedCultures.TryResolve(DefaultCulture, out _);
}
