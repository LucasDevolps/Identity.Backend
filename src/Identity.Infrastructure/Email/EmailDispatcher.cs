using System.Threading.Channels;
using Identity.Application.Abstractions;
using Microsoft.Extensions.Logging;

namespace Identity.Infrastructure.Email;

public sealed class EmailDispatcher(ILogger<EmailDispatcher> logger) : IEmailDispatcher
{
    private readonly Channel<EmailMessage> _channel = Channel.CreateBounded<EmailMessage>(
        new BoundedChannelOptions(1000) { FullMode = BoundedChannelFullMode.DropWrite, SingleReader = true });

    public ChannelReader<EmailMessage> Reader => _channel.Reader;

    public void Enqueue(EmailMessage message)
    {
        if (!_channel.Writer.TryWrite(message))
        {
            logger.LogWarning("The e-mail queue is full; a message was dropped.");
        }
    }
}
