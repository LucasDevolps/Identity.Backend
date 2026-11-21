namespace Identity.Api.Http;

public sealed record DisableMfaRequest(string? Password, string? Code);
