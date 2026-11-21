namespace Identity.Infrastructure.Security;

public sealed class PasswordHashingOptions
{
    public const string SectionName = "PasswordHashing";
    public const int MinimumIterations = 100_000;

    public int Iterations { get; set; } = 210_000;
}
