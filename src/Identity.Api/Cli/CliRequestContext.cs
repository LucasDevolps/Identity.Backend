using Identity.Application.Abstractions;

namespace Identity.Api.Cli;

internal sealed class CliRequestContext(string culture) : IRequestContext
{
    public string? IpAddress => null;

    public string? TraceId => null;

    public string? UserAgent => "identity-cli";

    public string Culture { get; } = culture;
}
