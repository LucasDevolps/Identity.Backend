namespace Identity.Domain.Sessions;

public enum RefreshOutcome
{
    Rotated,
    ReissuedWithinGrace,
    SessionInactive,
    ReuseDetected,
}
