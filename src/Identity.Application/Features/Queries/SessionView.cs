namespace Identity.Application.Features.Queries;

public sealed record SessionView(Guid Id, DateTimeOffset CreatedAt, DateTimeOffset LastRefreshedAt, DateTimeOffset AbsoluteExpiresAt, string AuthenticationMethods, string? UserAgent);
