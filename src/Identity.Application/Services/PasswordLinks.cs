using Identity.Application.Common;
using Identity.Domain.Recovery;
using Microsoft.Extensions.Options;

namespace Identity.Application.Services;

public sealed class PasswordLinks(IOptions<PasswordResetOptions> options)
{
    public const string TokenPlaceholder = "{token}";

    public string Build(PasswordTokenPurpose purpose, string token)
    {
        var settings = options.Value;
        var template = purpose == PasswordTokenPurpose.Activation && !string.IsNullOrWhiteSpace(settings.ActivationLinkTemplate)
            ? settings.ActivationLinkTemplate
            : settings.ResetLinkTemplate;
        return template.Replace(TokenPlaceholder, Uri.EscapeDataString(token), StringComparison.Ordinal);
    }
}
