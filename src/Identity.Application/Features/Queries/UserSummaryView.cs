namespace Identity.Application.Features.Queries;

public sealed record UserSummaryView(Guid Id, string Email, string DisplayName, bool IsAdministrator, string Status, bool MfaEnabled, DateTimeOffset CreatedAt, DateTimeOffset? LastLoginAt);
