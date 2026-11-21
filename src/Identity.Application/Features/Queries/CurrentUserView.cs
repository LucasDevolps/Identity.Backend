namespace Identity.Application.Features.Queries;

public sealed record CurrentUserView(Guid Id, string Email, string DisplayName, bool IsAdministrator, bool MfaEnabled, int RemainingRecoveryCodes);
