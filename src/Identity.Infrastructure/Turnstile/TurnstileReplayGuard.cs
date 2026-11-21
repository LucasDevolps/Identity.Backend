using System.Security.Cryptography;
using System.Text;
using Identity.Infrastructure.Security;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace Identity.Infrastructure.Turnstile;

public sealed class TurnstileReplayGuard(IConnectionMultiplexer redis, IOptions<DeploymentOptions> deployment)
{
    public static string Key(string deploymentId, string token) =>
        $"identity:{deploymentId}:turnstile:{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(token)))}";

    public async Task<bool> TryConsumeAsync(string token, CancellationToken cancellationToken) =>
        await redis.GetDatabase()
            .StringSetAsync(Key(deployment.Value.Id, token), 1, TurnstileOptions.ReplayWindow, When.NotExists)
            .WaitAsync(cancellationToken);
}
