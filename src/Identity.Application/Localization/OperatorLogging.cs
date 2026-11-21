using System.Diagnostics.CodeAnalysis;
using System.Resources;
using Microsoft.Extensions.Logging;

namespace Identity.Application.Localization;

public static class OperatorLogging
{
    [SuppressMessage("Usage", "CA2254:Template should be a static expression", Justification = "Templates come from .resx files; every culture keeps the same named placeholders, which ResourceParityTests enforces.")]
    public static void LogOperator(
        this ILogger logger,
        OperatorLocale locale,
        LogLevel level,
        ResourceManager resources,
        string name,
        params object?[] arguments)
    {
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(locale);
        if (logger.IsEnabled(level))
        {
            logger.Log(level, locale.Text(resources, name), arguments);
        }
    }
}
