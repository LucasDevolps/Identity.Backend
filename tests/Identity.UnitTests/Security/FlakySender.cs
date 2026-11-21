using System.Collections.Concurrent;
using Identity.Application.Abstractions;

namespace Identity.UnitTests.Security;

internal sealed class FlakySender : IEmailSender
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
