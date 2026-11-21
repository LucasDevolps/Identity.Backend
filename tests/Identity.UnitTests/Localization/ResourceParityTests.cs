using System.Text.RegularExpressions;
using System.Xml.Linq;
using Identity.UnitTests.Architecture;

namespace Identity.UnitTests.Localization;

public sealed partial class ResourceParityTests
{
    [Fact]
    public void Every_resource_file_has_an_english_translation_with_the_same_keys_and_placeholders()
    {
        var root = RepositoryRoot.Find();
        var neutralFiles = Directory.EnumerateFiles(root, "*Messages.resx", SearchOption.AllDirectories)
            .Where(file => !file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .ToList();
        var problems = new List<string>();

        foreach (var neutralFile in neutralFiles)
        {
            var englishFile = neutralFile[..^".resx".Length] + ".en.resx";
            if (!File.Exists(englishFile))
            {
                problems.Add($"{Path.GetFileName(neutralFile)} has no .en.resx");
                continue;
            }

            var neutral = Read(neutralFile);
            var english = Read(englishFile);
            problems.AddRange(neutral.Keys.Except(english.Keys).Select(key => $"{Path.GetFileName(englishFile)} misses {key}"));
            problems.AddRange(english.Keys.Except(neutral.Keys).Select(key => $"{Path.GetFileName(neutralFile)} misses {key}"));
            foreach (var key in neutral.Keys.Intersect(english.Keys))
            {
                if (string.IsNullOrWhiteSpace(neutral[key]) || string.IsNullOrWhiteSpace(english[key]))
                {
                    problems.Add($"{key} is empty");
                }
                else if (!Placeholders(neutral[key]).SetEquals(Placeholders(english[key])))
                {
                    problems.Add($"{key} uses different placeholders in pt-BR and en");
                }
                else if (string.Equals(neutral[key], english[key], StringComparison.Ordinal) && !IsLanguageNeutral(neutral[key]))
                {
                    problems.Add($"{key} is not translated");
                }
            }
        }

        Assert.True(neutralFiles.Count >= 5, "The resource files were not found.");
        Assert.Empty(problems);
    }

    private static Dictionary<string, string> Read(string file) =>
        XDocument.Load(file).Root!.Elements("data")
            .ToDictionary(data => (string)data.Attribute("name")!, data => (string?)data.Element("value") ?? string.Empty, StringComparer.Ordinal);

    private static HashSet<string> Placeholders(string value) =>
        PlaceholderPattern().Matches(value).Select(match => match.Value).ToHashSet(StringComparer.Ordinal);

    private static bool IsLanguageNeutral(string value) => !value.Any(char.IsLetter) || value.StartsWith("Smtp:", StringComparison.Ordinal);

    [GeneratedRegex(@"\{[A-Za-z0-9]+(?:[,:][^}]*)?\}", RegexOptions.CultureInvariant)]
    private static partial Regex PlaceholderPattern();
}
