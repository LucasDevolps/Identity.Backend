using Identity.Infrastructure.RateLimiting;
using Identity.Infrastructure.Security;
using Identity.UnitTests.Builders;
using Microsoft.Extensions.Options;

namespace Identity.UnitTests.Security;

public sealed class RateLimitPartitionerTests
{
    [Fact]
    public void Partition_is_a_stable_keyed_digest_without_the_original_value()
    {
        var partitioner = Partitioner("deployment-a", new string('k', 32));

        var first = partitioner.Partition(RateLimitPartitioner.IpKind, "203.0.113.7");
        var second = partitioner.Partition(RateLimitPartitioner.IpKind, "203.0.113.7");

        Assert.Equal(first, second);
        Assert.Matches("^ip:[0-9a-f]{32}$", first);
        Assert.DoesNotContain("203.0.113.7", first, StringComparison.Ordinal);
    }

    [Fact]
    public void Different_values_kinds_and_keys_give_different_partitions()
    {
        var partitioner = Partitioner("deployment-a", new string('k', 32));
        var otherKey = Partitioner("deployment-a", new string('z', 32));

        Assert.NotEqual(partitioner.Partition(RateLimitPartitioner.IpKind, "203.0.113.7"), partitioner.Partition(RateLimitPartitioner.IpKind, "203.0.113.8"));
        Assert.NotEqual(partitioner.Partition(RateLimitPartitioner.IpKind, "x")[3..], partitioner.Partition(RateLimitPartitioner.UserKind, "x")[2..]);
        Assert.NotEqual(partitioner.Partition(RateLimitPartitioner.IpKind, "203.0.113.7"), otherKey.Partition(RateLimitPartitioner.IpKind, "203.0.113.7"));
    }

    [Fact]
    public void Replicas_of_a_deployment_without_a_configured_key_agree()
    {
        Assert.Equal(
            Partitioner("deployment-a", null).Partition(RateLimitPartitioner.UserKind, "user"),
            Partitioner("deployment-a", null).Partition(RateLimitPartitioner.UserKind, "user"));
        Assert.NotEqual(
            Partitioner("deployment-a", null).Partition(RateLimitPartitioner.UserKind, "user"),
            Partitioner("deployment-b", null).Partition(RateLimitPartitioner.UserKind, "user"));
    }

    private static RateLimitPartitioner Partitioner(string deployment, string? key) =>
        new(Options.Create(new RateLimitingOptionsBuilder().WithPartitionKey(key).Build()), Options.Create(new DeploymentOptions { Id = deployment }));
}
