namespace Identity.Application.Common;

public sealed class PasswordResetOptions
{
    public const string SectionName = "PasswordReset";

    public int TokenMinutes { get; set; } = 15;

    public int ActivationTokenHours { get; set; } = 72;

    public string ResetLinkTemplate { get; set; } = string.Empty;

    public string ActivationLinkTemplate { get; set; } = string.Empty;

    public string ProductName { get; set; } = "Identity";
}
