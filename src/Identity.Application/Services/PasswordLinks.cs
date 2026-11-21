using Identity.Application.Abstractions;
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

    public EmailMessage ResetEmail(string to, string link) => new(
        to,
        $"{options.Value.ProductName}: redefinição de senha",
        $"Recebemos um pedido para redefinir a sua senha.\n\nAbra o link abaixo em até {options.Value.TokenMinutes} minutos:\n{link}\n\n" +
        "Se você não fez o pedido, ignore esta mensagem. A sua senha atual continua valendo.");

    public EmailMessage ActivationEmail(string to, string link) => new(
        to,
        $"{options.Value.ProductName}: ative a sua conta",
        $"Uma conta foi criada para você.\n\nDefina a sua senha pelo link abaixo em até {options.Value.ActivationTokenHours} horas:\n{link}\n\n" +
        "Se você não esperava esta mensagem, ignore-a.");

    public EmailMessage PasswordChangedEmail(string to) => new(
        to,
        $"{options.Value.ProductName}: senha alterada",
        "A senha da sua conta foi alterada e todas as sessões foram encerradas.\n\n" +
        "Se não foi você, solicite a redefinição de senha imediatamente e procure o administrador.");
}
