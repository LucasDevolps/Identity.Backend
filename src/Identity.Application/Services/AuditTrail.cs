using Identity.Application.Abstractions;
using Identity.Domain.Auditing;

namespace Identity.Application.Services;

public sealed class AuditTrail(IIdentityDbContext db, IRequestContext request, ISecurityTelemetry telemetry, TimeProvider clock)
{
    public void Record(
        string eventType,
        string outcome,
        Guid? userId = null,
        Guid? sessionId = null,
        Guid? actorUserId = null,
        string? detail = null)
    {
        db.AuditEvents.Add(AuditEvent.Create(eventType, outcome, clock.GetUtcNow(), userId, sessionId, actorUserId, request.IpAddress, request.TraceId, detail));
        telemetry.Record(eventType, outcome, userId, sessionId);
    }
}
