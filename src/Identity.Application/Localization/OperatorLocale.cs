using System.Globalization;
using System.Resources;

namespace Identity.Application.Localization;

public sealed class OperatorLocale(CultureInfo culture)
{
    public const string ConfigurationKey = LocalizationOptions.SectionName + ":" + nameof(LocalizationOptions.DefaultCulture);

    public CultureInfo Culture { get; } = culture;

    public static OperatorLocale FromName(string? name) => new(SupportedCultures.ResolveOrDefault(name));

    public string Text(ResourceManager resources, string name)
    {
        ArgumentNullException.ThrowIfNull(resources);
        return resources.GetString(name, Culture) ?? name;
    }

    public string Format(ResourceManager resources, string name, params object?[] arguments) =>
        string.Format(Culture, Text(resources, name), arguments);
}
