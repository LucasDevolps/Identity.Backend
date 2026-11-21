using Identity.Application.Common;
using Identity.Application.Services;
using Identity.UnitTests.Builders;
using Microsoft.Extensions.Options;

namespace Identity.UnitTests.Localization;

public sealed class EmailComposerTests
{
    private const string Link = "https://app.example.com/activate#token=abc";

    private readonly EmailComposer _composer = new(Options.Create(new PasswordResetOptions { ProductName = "Clube", TokenMinutes = 15, ActivationTokenHours = 72 }));

    [Fact]
    public void Activation_email_in_portuguese_has_subject_body_link_and_lifetime()
    {
        var message = _composer.Compose(new EmailRequestBuilder().InCulture("pt-BR").ForActivation(Link).Build());

        Assert.Equal("Clube: ative a sua conta", message.Subject);
        Assert.Contains("Uma conta foi criada para você.", message.TextBody, StringComparison.Ordinal);
        Assert.Contains("72 horas", message.TextBody, StringComparison.Ordinal);
        Assert.Contains(Link + "\n", message.TextBody, StringComparison.Ordinal);
        Assert.Equal("pt-BR", message.Culture);
    }

    [Fact]
    public void Activation_email_in_english_has_subject_body_link_and_lifetime()
    {
        var message = _composer.Compose(new EmailRequestBuilder().InCulture("en").ForActivation(Link).Build());

        Assert.Equal("Clube: activate your account", message.Subject);
        Assert.Contains("An account was created for you.", message.TextBody, StringComparison.Ordinal);
        Assert.Contains("72 hours", message.TextBody, StringComparison.Ordinal);
        Assert.Contains(Link + "\n", message.TextBody, StringComparison.Ordinal);
        Assert.Equal("en", message.Culture);
    }

    [Fact]
    public void Reset_email_mentions_the_token_lifetime_in_each_language()
    {
        var portuguese = _composer.Compose(new EmailRequestBuilder().InCulture("pt-BR").ForPasswordReset(Link).Build());
        var english = _composer.Compose(new EmailRequestBuilder().InCulture("en").ForPasswordReset(Link).Build());

        Assert.Contains("15 minutos", portuguese.TextBody, StringComparison.Ordinal);
        Assert.Contains("15 minutes", english.TextBody, StringComparison.Ordinal);
        Assert.Equal("Clube: password reset", english.Subject);
    }

    [Fact]
    public void Password_changed_email_has_no_link_and_is_translated()
    {
        var portuguese = _composer.Compose(new EmailRequestBuilder().InCulture("pt-BR").ForPasswordChanged().Build());
        var english = _composer.Compose(new EmailRequestBuilder().InCulture("en").ForPasswordChanged().Build());

        Assert.Equal("Clube: senha alterada", portuguese.Subject);
        Assert.Equal("Clube: password changed", english.Subject);
        Assert.StartsWith("The password of your account was changed", english.TextBody, StringComparison.Ordinal);
    }

    [Fact]
    public void Regional_english_resolves_to_english()
    {
        var message = _composer.Compose(new EmailRequestBuilder().InCulture("en-GB").ForPasswordChanged().Build());

        Assert.Equal("en", message.Culture);
        Assert.Equal("Clube: password changed", message.Subject);
    }

    [Fact]
    public void Unsupported_culture_falls_back_to_brazilian_portuguese()
    {
        var message = _composer.Compose(new EmailRequestBuilder().InCulture("es").ForPasswordChanged().Build());

        Assert.Equal("pt-BR", message.Culture);
        Assert.Equal("Clube: senha alterada", message.Subject);
    }

    [Fact]
    public void Templates_that_need_a_link_refuse_a_request_without_one()
    {
        var request = new EmailRequestBuilder().ForPasswordReset(Link).Build() with { Link = null };

        Assert.Throws<ArgumentException>(() => _composer.Compose(request));
    }
}
