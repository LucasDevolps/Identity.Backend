using Identity.Application.Abstractions;

namespace Identity.Api.Cli;

internal sealed class CliRequestContext : IRequestContext
{
    public string? IpAddress => null;

    public string? TraceId => null;

    public string? UserAgent => "identity-cli";
}
