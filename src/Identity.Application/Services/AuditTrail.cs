using Identity.Application.Abstractions;
using Identity.Domain.Auditing;

namespace Identity.Application.Services;

public static class SecurityEvents
{
    public const string Login = "login";
    public const string LoginMfa = "login.mfa";
    public const string Lockout = "lockout";
    public const string Refresh = "refresh";
    public const string Logout = "logout";
    public const string LogoutAll = "logout.all";
    public const string SessionsRevoked = "sessions.revoked";
    public const string PasswordChanged = "password.changed";
    public const string PasswordForgot = "password.forgot";
    public const string PasswordReset = "password.reset";
    public const string MfaEnrollment = "mfa.enrollment";
    public const string MfaDisabled = "mfa.disabled";
    public const string MfaRecoveryCodes = "mfa.recovery_codes";
    public const string UserCreated = "user.created";
    public const string UserDisabled = "user.disabled";
    public const string UserEnabled = "user.enabled";
    public const string AdministratorBootstrap = "administrator.bootstrap";
}

public static class Outcomes
{
    public const string Success = "success";
    public const string Failure = "failure";
    public const string Blocked = "blocked";
    public const string Locked = "locked";
    public const string MfaRequired = "mfa_required";
    public const string MfaEnrollmentRequired = "mfa_enrollment_required";
    public const string Rotated = "rotated";
    public const string ReissuedWithinGrace = "reissued_within_grace";
    public const string ReuseDetected = "reuse_detected";
    public const string Rejected = "rejected";
    public const string Issued = "issued";
    public const string Ignored = "ignored";
    public const string Started = "started";
}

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
