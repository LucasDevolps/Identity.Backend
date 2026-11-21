namespace Identity.Domain.Sessions;

public sealed record RefreshResult(RefreshOutcome Outcome, RefreshToken? Token)
{
    public bool Succeeded => Token is not null;
}
