namespace Identity.Application.Abstractions;

public interface ISecurityTelemetry
{
    void Record(string eventType, string outcome, Guid? userId, Guid? sessionId);
}
