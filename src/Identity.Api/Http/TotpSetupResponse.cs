namespace Identity.Api.Http;

public sealed record TotpSetupResponse(string Secret, string OtpauthUri);
