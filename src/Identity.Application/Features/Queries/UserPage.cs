namespace Identity.Application.Features.Queries;

public sealed record UserPage(IReadOnlyList<UserSummaryView> Items, int Page, int PageSize, int Total);
