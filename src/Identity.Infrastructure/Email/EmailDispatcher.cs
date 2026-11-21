using System.Threading.Channels;
using Identity.Application.Abstractions;
using Identity.Application.Localization;
using Identity.Infrastructure.Resources;
using Microsoft.Extensions.Logging;

namespace Identity.Infrastructure.Email;

public sealed class EmailDispatcher(OperatorLocale locale, ILogger<EmailDispatcher> logger) : IEmailDispatcher
{
    private readonly Channel<EmailRequest> _channel = Channel.CreateBounded<EmailRequest>(
        new BoundedChannelOptions(1000) { FullMode = BoundedChannelFullMode.DropWrite, SingleReader = true });

    public ChannelReader<EmailRequest> Reader => _channel.Reader;

    public void Enqueue(EmailRequest request)
    {
        if (!_channel.Writer.TryWrite(request))
        {
            logger.LogOperator(locale, LogLevel.Warning, InfrastructureMessages.ResourceManager, nameof(InfrastructureMessages.LogEmailQueueFull));
        }
    }
}
