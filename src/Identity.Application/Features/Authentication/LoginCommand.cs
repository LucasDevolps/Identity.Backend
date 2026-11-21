namespace Identity.Application.Features.Authentication;

public sealed record LoginCommand(string Email, string Password);
