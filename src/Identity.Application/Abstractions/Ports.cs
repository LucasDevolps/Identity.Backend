using Identity.Domain.Sessions;
using Identity.Domain.Users;

namespace Identity.Application.Abstractions;

public enum PasswordCheck
{
    Failed,
    Success,
    SuccessRehashNeeded,
}

public interface IPasswordHashing
{
    string Hash(string password);

    PasswordCheck Verify(string passwordHash, string password);

    void VerifyAgainstDummy(string password);
}

public sealed record IssuedAccessToken(string Token, DateTimeOffset ExpiresAt);

public interface IAccessTokenIssuer
{
    IssuedAccessToken Issue(User user, Session session, DateTimeOffset now);
}

public sealed record AccessTokenSubject(Guid UserId, Guid SessionId, DateTimeOffset ExpiresAt);

public interface IAccessTokenReader
{
    Task<AccessTokenSubject?> ReadAsync(string token, CancellationToken cancellationToken);
}

public interface ISecretProtector
{
    string Protect(byte[] secret);

    byte[] Unprotect(string protectedSecret);
}

public sealed record EmailMessage(string To, string Subject, string TextBody);

public interface IEmailSender
{
    Task SendAsync(EmailMessage message, CancellationToken cancellationToken);
}

public interface IEmailDispatcher
{
    void Enqueue(EmailMessage message);
}

public interface IRequestContext
{
    string? IpAddress { get; }

    string? TraceId { get; }

    string? UserAgent { get; }
}

public interface ISecurityTelemetry
{
    void Record(string eventType, string outcome, Guid? userId, Guid? sessionId);
}
