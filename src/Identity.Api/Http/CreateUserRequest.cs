namespace Identity.Api.Http;

public sealed record CreateUserRequest(string? Email, string? DisplayName, bool IsAdministrator);
