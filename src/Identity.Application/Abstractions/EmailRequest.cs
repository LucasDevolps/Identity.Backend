namespace Identity.Application.Abstractions;

public sealed record EmailRequest(string To, EmailTemplate Template, string Culture, string? Link = null);
