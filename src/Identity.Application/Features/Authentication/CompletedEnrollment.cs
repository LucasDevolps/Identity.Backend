using Identity.Application.Services;

namespace Identity.Application.Features.Authentication;

public sealed record CompletedEnrollment(IssuedSession Session, IReadOnlyList<string> RecoveryCodes);
