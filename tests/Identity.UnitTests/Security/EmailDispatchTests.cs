using System.Collections.Concurrent;
using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Services;
using Identity.Domain.Recovery;
using Identity.Infrastructure.Email;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Identity.UnitTests.Security;

public sealed class EmailDispatchTests
{
    [Fact]
    public async Task Worker_keeps_delivering_after_a_failed_message()
    {
        var sender = new FlakySender();
        var dispatcher = new EmailDispatcher(NullLogger<EmailDispatcher>.Instance);
        using var worker = new EmailDispatchWorker(dispatcher, sender, NullLogger<EmailDispatchWorker>.Instance);
        await worker.StartAsync(CancellationToken.None);

        dispatcher.Enqueue(new EmailMessage("fail@example.com", "s", "b"));
        dispatcher.Enqueue(new EmailMessage("ok@example.com", "s", "b"));
        for (var i = 0; i < 100 && sender.Delivered.IsEmpty; i++)
        {
            await Task.Delay(20);
        }

        await worker.StopAsync(CancellationToken.None);
        Assert.Equal(["ok@example.com"], sender.Delivered);
    }

    [Fact]
    public void Full_queue_drops_new_messages_without_throwing()
    {
        var dispatcher = new EmailDispatcher(NullLogger<EmailDispatcher>.Instance);
        for (var i = 0; i < 1001; i++)
        {
            dispatcher.Enqueue(new EmailMessage($"u{i}@example.com", "s", "b"));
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
            ProductName = "Clube",
        }));

        Assert.Equal("https://app.example.com/reset#token=a%2Bb", links.Build(PasswordTokenPurpose.Reset, "a+b"));
        Assert.Equal("https://app.example.com/activate#token=x", links.Build(PasswordTokenPurpose.Activation, "x"));
        Assert.StartsWith("Clube:", links.ActivationEmail("a@example.com", "link").Subject, StringComparison.Ordinal);
    }

    [Fact]
    public void Activation_falls_back_to_reset_template()
    {
        var links = new PasswordLinks(Options.Create(new PasswordResetOptions { ResetLinkTemplate = "https://app.example.com/reset#token={token}" }));

        Assert.Equal("https://app.example.com/reset#token=x", links.Build(PasswordTokenPurpose.Activation, "x"));
    }

    private sealed class FlakySender : IEmailSender
    {
        public ConcurrentQueue<string> Delivered { get; } = new();

        public Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
        {
            if (message.To.StartsWith("fail", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("smtp down");
            }

            Delivered.Enqueue(message.To);
            return Task.CompletedTask;
        }
    }
}
