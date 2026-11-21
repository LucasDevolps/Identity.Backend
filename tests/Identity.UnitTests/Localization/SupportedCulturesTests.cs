using Identity.Application.Localization;

namespace Identity.UnitTests.Localization;

public sealed class SupportedCulturesTests
{
    [Fact]
    public void Brazilian_portuguese_is_the_default() => Assert.Equal("pt-BR", SupportedCultures.ResolveOrDefault(null).Name);

    [Fact]
    public void Regional_english_resolves_to_neutral_english()
    {
        Assert.True(SupportedCultures.TryResolve("en-US", out var culture));
        Assert.Equal("en", culture.Name);
    }

    [Fact]
    public void Exact_culture_names_are_case_insensitive()
    {
        Assert.True(SupportedCultures.TryResolve("PT-br", out var culture));
        Assert.Equal("pt-BR", culture.Name);
    }

    [Fact]
    public void Unsupported_language_is_not_resolved_and_falls_back_to_the_default()
    {
        Assert.False(SupportedCultures.TryResolve("es-ES", out _));
        Assert.Equal("pt-BR", SupportedCultures.ResolveOrDefault("es-ES").Name);
    }

    [Fact]
    public void Portuguese_from_portugal_is_not_brazilian_portuguese() => Assert.False(SupportedCultures.TryResolve("pt-PT", out _));

    [Fact]
    public void Invalid_culture_name_is_not_resolved() => Assert.False(SupportedCultures.TryResolve("not a culture!", out _));

    [Fact]
    public void Operator_locale_formats_with_its_own_culture()
    {
        var english = OperatorLocale.FromName("en");

        Assert.Equal("en", english.Culture.Name);
        Assert.Equal(
            "ConnectionStrings:Redis is required.",
            english.Format(Identity.Infrastructure.Resources.InfrastructureMessages.ResourceManager, nameof(Identity.Infrastructure.Resources.InfrastructureMessages.ConnectionStringRequired), "Redis"));
    }

    [Fact]
    public void Localization_options_reject_unsupported_default_culture()
    {
        Assert.True(new LocalizationOptions { DefaultCulture = "en" }.IsValid());
        Assert.False(new LocalizationOptions { DefaultCulture = "fr" }.IsValid());
    }
}
