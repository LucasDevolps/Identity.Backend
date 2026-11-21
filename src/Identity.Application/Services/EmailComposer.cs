using System.Globalization;
using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Localization;
using Identity.Application.Resources;
using Microsoft.Extensions.Options;

namespace Identity.Application.Services;

public sealed class EmailComposer(IOptions<PasswordResetOptions> options)
{
    public EmailMessage Compose(EmailRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var culture = SupportedCultures.ResolveOrDefault(request.Culture);
        var settings = options.Value;
        var (subject, body) = request.Template switch
        {
            EmailTemplate.PasswordReset => (
                Text(nameof(ApplicationMessages.EmailResetSubject), culture, settings.ProductName),
                Text(nameof(ApplicationMessages.EmailResetBody), culture, RequiredLink(request), settings.TokenMinutes)),
            EmailTemplate.AccountActivation => (
                Text(nameof(ApplicationMessages.EmailActivationSubject), culture, settings.ProductName),
                Text(nameof(ApplicationMessages.EmailActivationBody), culture, RequiredLink(request), settings.ActivationTokenHours)),
            EmailTemplate.PasswordChanged => (
                Text(nameof(ApplicationMessages.EmailPasswordChangedSubject), culture, settings.ProductName),
                Text(nameof(ApplicationMessages.EmailPasswordChangedBody), culture)),
            _ => throw new ArgumentOutOfRangeException(nameof(request)),
        };
        return new EmailMessage(request.To, subject, body, culture.Name);
    }

    private static string RequiredLink(EmailRequest request) =>
        request.Link ?? throw new ArgumentException(null, nameof(request));

    private static string Text(string name, CultureInfo culture, params object?[] arguments) =>
        string.Format(culture, ApplicationMessages.ResourceManager.GetString(name, culture)!, arguments);
}
