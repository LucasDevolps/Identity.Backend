using System.Security.Cryptography;
using System.Text;
using Identity.Infrastructure.Security;
using Microsoft.Extensions.Options;

namespace Identity.Infrastructure.RateLimiting;

public sealed class RateLimitPartitioner
{
    public const string IpKind = "ip";
    public const string UserKind = "u";

    private readonly byte[] _key;

    public RateLimitPartitioner(IOptions<RateLimitingOptions> options, IOptions<DeploymentOptions> deployment)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(deployment);
        _key = string.IsNullOrWhiteSpace(options.Value.PartitionKey)
            ? SHA256.HashData(Encoding.UTF8.GetBytes($"identity-rate-limit:{deployment.Value.Id}"))
            : SHA256.HashData(Encoding.UTF8.GetBytes(options.Value.PartitionKey));
    }

    public string Partition(string kind, string value)
    {
        ArgumentException.ThrowIfNullOrEmpty(kind);
        var digest = HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes($"{kind}:{value}"));
        return $"{kind}:{Convert.ToHexStringLower(digest.AsSpan(0, 16))}";
    }
}
