using Identity.Application.Abstractions;
using Identity.Application.Localization;

namespace Identity.UnitTests.Builders;

public sealed class EmailRequestBuilder
{
    private string _to = "user@example.com";
    private EmailTemplate _template = EmailTemplate.PasswordChanged;
    private string _culture = SupportedCultures.Default;
    private string? _link;

    public EmailRequestBuilder To(string address)
    {
        _to = address;
        return this;
    }

    public EmailRequestBuilder InCulture(string culture)
    {
        _culture = culture;
        return this;
    }

    public EmailRequestBuilder ForPasswordReset(string link)
    {
        _template = EmailTemplate.PasswordReset;
        _link = link;
        return this;
    }

    public EmailRequestBuilder ForActivation(string link)
    {
        _template = EmailTemplate.AccountActivation;
        _link = link;
        return this;
    }

    public EmailRequestBuilder ForPasswordChanged()
    {
        _template = EmailTemplate.PasswordChanged;
        _link = null;
        return this;
    }

    public EmailRequest Build() => new(_to, _template, _culture, _link);
}
