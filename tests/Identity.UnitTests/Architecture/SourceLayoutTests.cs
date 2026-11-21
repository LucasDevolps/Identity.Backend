using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Identity.UnitTests.Architecture;

public sealed class SourceLayoutTests
{
    private static readonly string[] SourceFolders = ["src", "samples", "tests"];
    private static readonly string[] IgnoredSegments = ["bin", "obj", "Migrations"];

    [Fact]
    public void Every_handwritten_source_file_declares_exactly_one_type_named_after_the_file()
    {
        var root = RepositoryRoot.Find();
        var files = SourceFolders
            .SelectMany(folder => Directory.EnumerateFiles(Path.Combine(root, folder), "*.cs", SearchOption.AllDirectories))
            .Where(file => !Path.GetRelativePath(root, file).Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Any(IgnoredSegments.Contains))
            .ToList();

        var violations = files
            .Select(file => (File: Path.GetRelativePath(root, file), Types: DeclaredTypes(file)))
            .Where(entry => entry.Types.Count != 1 || entry.Types[0] != Path.GetFileNameWithoutExtension(entry.File))
            .Select(entry => $"{entry.File}: [{string.Join(", ", entry.Types)}]")
            .ToList();

        Assert.True(files.Count > 100, "The source tree was not found.");
        Assert.Empty(violations);
    }

    private static List<string> DeclaredTypes(string file) =>
        CSharpSyntaxTree.ParseText(File.ReadAllText(file)).GetRoot()
            .DescendantNodes()
            .Select(node => node switch
            {
                TypeDeclarationSyntax { TypeParameterList: { } parameters } type => $"{type.Identifier.Text}{{{string.Join(',', parameters.Parameters.Select(p => p.Identifier.Text))}}}",
                BaseTypeDeclarationSyntax type => type.Identifier.Text,
                DelegateDeclarationSyntax @delegate => @delegate.Identifier.Text,
                _ => null,
            })
            .OfType<string>()
            .ToList();
}
