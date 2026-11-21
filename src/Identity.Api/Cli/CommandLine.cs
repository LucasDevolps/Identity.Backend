namespace Identity.Api.Cli;

public static class CommandLine
{
    public const string Migrate = "migrate";
    public const string BootstrapAdmin = "bootstrap-admin";
    public const string HealthCheck = "healthcheck";

    public static bool IsCommand(string argument) => argument is Migrate or BootstrapAdmin or HealthCheck;

    public static async Task<int> RunAsync(string[] args, TextWriter output, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(args);
        var configurationArgs = args[1..].Where(a => a.StartsWith("--", StringComparison.Ordinal) && a.Contains('=', StringComparison.Ordinal)).ToArray();
        var commandArgs = args[1..].Except(configurationArgs, StringComparer.Ordinal).ToArray();
        var builder = Host.CreateApplicationBuilder(configurationArgs);
        return args[0] switch
        {
            Migrate => await MigrateCommand.RunAsync(builder, output, cancellationToken),
            BootstrapAdmin => await BootstrapAdminCommand.RunAsync(builder, commandArgs, output, cancellationToken),
            _ => await HealthProbeCommand.RunAsync(builder.Configuration, output, cancellationToken),
        };
    }
}
