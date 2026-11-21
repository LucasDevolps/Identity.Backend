namespace Identity.Application.Common;

public sealed class MfaOptions
{
    public const string SectionName = "Mfa";

    public bool RequiredForAdministrators { get; set; } = true;

    public string Issuer { get; set; } = "Identity";

    public int ChallengeMinutes { get; set; } = 5;

    public int MaxAttempts { get; set; } = 5;

    public int AllowedTimeStepDrift { get; set; } = 1;
}
