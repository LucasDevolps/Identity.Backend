using System.Collections.Concurrent;
using Identity.Application.Abstractions;

namespace Identity.UnitTests.Security;

internal sealed class FlakySender : IEmailSender
{
    public ConcurrentQueue<EmailMessage> Delivered { get; } = new();

    public Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
    {
        if (message.To.StartsWith("fail", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("smtp down");
        }

        Delivered.Enqueue(message);
        return Task.CompletedTask;
    }

    public async Task WaitForAsync(int count)
    {
        for (var attempt = 0; attempt < 200 && Delivered.Count < count; attempt++)
        {
            await Task.Delay(20);
        }
    }
}
