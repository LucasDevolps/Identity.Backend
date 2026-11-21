namespace Identity.Api.Http;

public sealed record ChangePasswordRequest(string? CurrentPassword, string? NewPassword);
