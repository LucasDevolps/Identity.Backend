using System.Globalization;

namespace Identity.Application.Localization;

public static class SupportedCultures
{
    public const string Default = "pt-BR";
    public const string English = "en";

    public static readonly IReadOnlyList<CultureInfo> All = [CultureInfo.GetCultureInfo(Default), CultureInfo.GetCultureInfo(English)];

    public static bool TryResolve(string? name, out CultureInfo culture)
    {
        culture = All[0];
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        CultureInfo requested;
        try
        {
            requested = CultureInfo.GetCultureInfo(name.Trim());
        }
        catch (CultureNotFoundException)
        {
            return false;
        }

        for (var candidate = requested; !string.IsNullOrEmpty(candidate.Name); candidate = candidate.Parent)
        {
            var match = All.FirstOrDefault(supported => string.Equals(supported.Name, candidate.Name, StringComparison.OrdinalIgnoreCase));
            if (match is not null)
            {
                culture = match;
                return true;
            }
        }

        return false;
    }

    public static CultureInfo ResolveOrDefault(string? name) => TryResolve(name, out var culture) ? culture : All[0];
}
