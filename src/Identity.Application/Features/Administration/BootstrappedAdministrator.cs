using Identity.Application.Abstractions;

namespace Identity.Application.Features.Administration;

public sealed record BootstrappedAdministrator(Guid UserId, string Email, string ActivationLink, DateTimeOffset ExpiresAt, EmailMessage ActivationMessage);
