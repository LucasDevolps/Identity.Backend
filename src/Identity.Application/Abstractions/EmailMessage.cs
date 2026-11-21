namespace Identity.Application.Abstractions;

public sealed record EmailMessage(string To, string Subject, string TextBody, string Culture);
