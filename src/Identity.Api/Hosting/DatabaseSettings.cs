namespace Identity.Api.Hosting;

public sealed class DatabaseSettings
{
    public const string SectionName = "Database";

    public bool VerifySchemaOnStartup { get; set; } = true;
}
