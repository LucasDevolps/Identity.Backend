namespace Identity.Application.Abstractions;

public interface IRequestContext
{
    string? IpAddress { get; }

    string? TraceId { get; }

    string? UserAgent { get; }

    string Culture { get; }
}
