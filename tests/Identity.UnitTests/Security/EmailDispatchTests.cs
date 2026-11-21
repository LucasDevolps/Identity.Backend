using System.Globalization;
using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Localization;
using Identity.Application.Services;
using Identity.Domain.Recovery;
using Identity.Infrastructure.Email;
using Identity.UnitTests.Builders;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Identity.UnitTests.Security;

public sealed class EmailDispatchTests
{
    private static readonly OperatorLocale Locale = OperatorLocale.FromName(null);

    [Fact]
    public async Task Worker_keeps_delivering_after_a_failed_message()
    {
        var sender = new FlakySender();
        var dispatcher = new EmailDispatcher(Locale, NullLogger<EmailDispatcher>.Instance);
        using var worker = new EmailDispatchWorker(dispatcher, Composer(), sender, Locale, NullLogger<EmailDispatchWorker>.Instance);
        await worker.StartAsync(CancellationToken.None);

        dispatcher.Enqueue(new EmailRequestBuilder().To("fail@example.com").Build());
        dispatcher.Enqueue(new EmailRequestBuilder().To("ok@example.com").Build());
        await sender.WaitForAsync(1);

        await worker.StopAsync(CancellationToken.None);
        Assert.Equal(["ok@example.com"], sender.Delivered.Select(m => m.To));
    }

    [Fact]
    public async Task Worker_renders_with_the_culture_carried_by_the_queued_request_not_the_ambient_culture()
    {
        var sender = new FlakySender();
        var dispatcher = new EmailDispatcher(Locale, NullLogger<EmailDispatcher>.Instance);
        using var worker = new EmailDispatchWorker(dispatcher, Composer(), sender, Locale, NullLogger<EmailDispatchWorker>.Instance);
        var ambient = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("pt-BR");
        try
        {
            await worker.StartAsync(CancellationToken.None);
            dispatcher.Enqueue(new EmailRequestBuilder().To("en@example.com").InCulture("en").ForPasswordReset("https://app.example.com/reset#token=abc").Build());
            dispatcher.Enqueue(new EmailRequestBuilder().To("pt@example.com").InCulture("pt-BR").ForPasswordReset("https://app.example.com/reset#token=def").Build());
            await sender.WaitForAsync(2);
        }
        finally
        {
            CultureInfo.CurrentUICulture = ambient;
            await worker.StopAsync(CancellationToken.None);
        }

        var english = sender.Delivered.Single(m => m.To == "en@example.com");
        var portuguese = sender.Delivered.Single(m => m.To == "pt@example.com");
        Assert.Equal("Clube: password reset", english.Subject);
        Assert.StartsWith("We received a request to reset your password.", english.TextBody, StringComparison.Ordinal);
        Assert.Equal("en", english.Culture);
        Assert.Equal("Clube: redefinição de senha", portuguese.Subject);
        Assert.StartsWith("Recebemos um pedido para redefinir a sua senha.", portuguese.TextBody, StringComparison.Ordinal);
        Assert.Equal("pt-BR", portuguese.Culture);
    }

    [Fact]
    public void Full_queue_drops_new_messages_without_throwing()
    {
        var dispatcher = new EmailDispatcher(Locale, NullLogger<EmailDispatcher>.Instance);
        for (var i = 0; i < 1001; i++)
        {
            dispatcher.Enqueue(new EmailRequestBuilder().To($"u{i}@example.com").Build());
        }

        Assert.Equal(1000, dispatcher.Reader.Count);
    }

    [Fact]
    public void Links_use_the_activation_template_and_escape_tokens()
    {
        var links = new PasswordLinks(Options.Create(new PasswordResetOptions
        {
            ResetLinkTemplate = "https://app.example.com/reset#token={token}",
            ActivationLinkTemplate = "https://app.example.com/activate#token={token}",
        }));

        Assert.Equal("https://app.example.com/reset#token=a%2Bb", links.Build(PasswordTokenPurpose.Reset, "a+b"));
        Assert.Equal("https://app.example.com/activate#token=x", links.Build(PasswordTokenPurpose.Activation, "x"));
    }

    [Fact]
    public void Activation_falls_back_to_reset_template()
    {
        var links = new PasswordLinks(Options.Create(new PasswordResetOptions { ResetLinkTemplate = "https://app.example.com/reset#token={token}" }));

        Assert.Equal("https://app.example.com/reset#token=x", links.Build(PasswordTokenPurpose.Activation, "x"));
    }

    private static EmailComposer Composer() => new(Options.Create(new PasswordResetOptions { ProductName = "Clube" }));
}
