namespace Identity.Api.Http;

public sealed record ResetPasswordRequest(string? Token, string? NewPassword);
