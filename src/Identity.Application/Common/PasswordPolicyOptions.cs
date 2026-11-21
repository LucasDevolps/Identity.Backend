namespace Identity.Application.Common;

public sealed class PasswordPolicyOptions
{
    public const string SectionName = "PasswordPolicy";

    public int MinLength { get; set; } = 12;

    public int MaxLength { get; set; } = 128;
}
