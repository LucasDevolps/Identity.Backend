using Identity.Application.Abstractions;
using Identity.Application.Localization;
using Identity.Infrastructure.Resources;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Identity.Infrastructure.Persistence;

public sealed class CleanupService(IServiceScopeFactory scopes, TimeProvider clock, OperatorLocale locale, ILogger<CleanupService> logger) : BackgroundService
{
    public static readonly TimeSpan Retention = TimeSpan.FromDays(1);
    private const int BatchSize = 500;

    public async Task<int> RunOnceAsync(CancellationToken cancellationToken)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IIdentityDbContext>();
        var cutoff = clock.GetUtcNow() - Retention;

        var sessionIds = await db.Sessions.Where(s => s.AbsoluteExpiresAt < cutoff).OrderBy(s => s.AbsoluteExpiresAt)
            .Select(s => s.Id).Take(BatchSize).ToListAsync(cancellationToken);
        var removed = sessionIds.Count == 0 ? 0 : await db.Sessions.Where(s => sessionIds.Contains(s.Id)).ExecuteDeleteAsync(cancellationToken);
        removed += await db.PasswordResetTokens.Where(t => t.ExpiresAt < cutoff).ExecuteDeleteAsync(cancellationToken);
        removed += await db.MfaChallenges.Where(c => c.ExpiresAt < cutoff).ExecuteDeleteAsync(cancellationToken);
        if (removed > 0)
        {
            logger.LogOperator(locale, LogLevel.Information, InfrastructureMessages.ResourceManager, nameof(InfrastructureMessages.LogCleanupRemoved), removed);
        }

        return removed;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception)
            {
                logger.LogOperator(locale, LogLevel.Error, InfrastructureMessages.ResourceManager, nameof(InfrastructureMessages.LogCleanupFailed), exception.GetType().Name);
            }

            try
            {
                await Task.Delay(TimeSpan.FromHours(1), clock, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }
}
