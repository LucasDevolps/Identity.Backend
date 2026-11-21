namespace Identity.Application.Features.Queries;

public sealed record UserDetailsView(UserSummaryView User, bool HasPassword, bool LockedOut, IReadOnlyList<SessionView> ActiveSessions);
