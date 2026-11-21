using System.Diagnostics;
using System.Diagnostics.Metrics;
using Identity.Application.Abstractions;
using Microsoft.Extensions.Logging;

namespace Identity.Infrastructure.Telemetry;

public sealed class IdentityTelemetry : ISecurityTelemetry
{
    public const string MeterName = "Identity.Auth";
    public const string ActivitySourceName = "Identity.Auth";

    private readonly Counter<long> _securityEvents;
    private readonly Counter<long> _rateLimitRejections;
    private readonly Counter<long> _rateLimitStoreFailures;
    private readonly ILogger<IdentityTelemetry> _logger;

    public IdentityTelemetry(IMeterFactory meterFactory, ILogger<IdentityTelemetry> logger)
    {
        ArgumentNullException.ThrowIfNull(meterFactory);
        var meter = meterFactory.Create(MeterName);
        _securityEvents = meter.CreateCounter<long>("identity.security.events", description: "Authentication and session security events.");
        _rateLimitRejections = meter.CreateCounter<long>("identity.rate_limit.rejections", description: "Requests rejected by rate limiting.");
        _rateLimitStoreFailures = meter.CreateCounter<long>("identity.rate_limit.store_failures", description: "Failures reaching the shared rate limit store.");
        _logger = logger;
    }

    public void Record(string eventType, string outcome, Guid? userId, Guid? sessionId)
    {
        _securityEvents.Add(1, new KeyValuePair<string, object?>("event", eventType), new KeyValuePair<string, object?>("outcome", outcome));
        Activity.Current?.AddEvent(new ActivityEvent("identity.security_event", tags: new ActivityTagsCollection
        {
            ["identity.event"] = eventType,
            ["identity.outcome"] = outcome,
        }));
        _logger.LogInformation("Security event {EventType} with outcome {Outcome} for user {UserId} and session {SessionId}.", eventType, outcome, userId, sessionId);
    }

    public void RateLimitRejected(string policy) =>
        _rateLimitRejections.Add(1, new KeyValuePair<string, object?>("policy", policy));

    public void RateLimitStoreFailure(string policy) =>
        _rateLimitStoreFailures.Add(1, new KeyValuePair<string, object?>("policy", policy));
}
