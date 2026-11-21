namespace Identity.Application.Services;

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
