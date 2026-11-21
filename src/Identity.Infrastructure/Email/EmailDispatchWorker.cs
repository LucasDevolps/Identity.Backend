using Identity.Application.Abstractions;
using Identity.Application.Localization;
using Identity.Application.Services;
using Identity.Infrastructure.Resources;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Identity.Infrastructure.Email;

public sealed class EmailDispatchWorker(
    EmailDispatcher dispatcher,
    EmailComposer composer,
    IEmailSender sender,
    OperatorLocale locale,
    ILogger<EmailDispatchWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await foreach (var request in dispatcher.Reader.ReadAllAsync(stoppingToken))
            {
                try
                {
                    await sender.SendAsync(composer.Compose(request), stoppingToken);
                }
                catch (Exception exception) when (exception is not OperationCanceledException)
                {
                    logger.LogOperator(locale, LogLevel.Error, InfrastructureMessages.ResourceManager, nameof(InfrastructureMessages.LogEmailDeliveryFailed), exception.GetType().Name);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            logger.LogOperator(locale, LogLevel.Debug, InfrastructureMessages.ResourceManager, nameof(InfrastructureMessages.LogEmailDispatcherStopped));
        }
    }
}
