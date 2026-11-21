namespace Identity.Application.Features.Queries;

public sealed record ListUsersQuery(int Page, int PageSize, string? Search);
