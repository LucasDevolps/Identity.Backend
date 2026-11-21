namespace Identity.Domain.Auditing;

public sealed class AuditEvent
{
    public const int DetailMaxLength = 256;

    private AuditEvent()
    {
    }

    public long Id { get; private set; }

    public DateTimeOffset OccurredAt { get; private set; }

    public string EventType { get; private set; } = string.Empty;

    public string Outcome { get; private set; } = string.Empty;

    public Guid? UserId { get; private set; }

    public Guid? SessionId { get; private set; }

    public Guid? ActorUserId { get; private set; }

    public string? IpAddress { get; private set; }

    public string? TraceId { get; private set; }

    public string? Detail { get; private set; }

    public static AuditEvent Create(
        string eventType,
        string outcome,
        DateTimeOffset now,
        Guid? userId = null,
        Guid? sessionId = null,
        Guid? actorUserId = null,
        string? ipAddress = null,
        string? traceId = null,
        string? detail = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventType);
        ArgumentException.ThrowIfNullOrWhiteSpace(outcome);
        return new AuditEvent
        {
            OccurredAt = now,
            EventType = eventType,
            Outcome = outcome,
            UserId = userId,
            SessionId = sessionId,
            ActorUserId = actorUserId,
            IpAddress = ipAddress is { Length: > 45 } ? ipAddress[..45] : ipAddress,
            TraceId = traceId is { Length: > 32 } ? traceId[..32] : traceId,
            Detail = detail is { Length: > DetailMaxLength } ? detail[..DetailMaxLength] : detail,
        };
    }
}
