using Identity.Domain.Auditing;
using Identity.Domain.Mfa;
using Identity.Domain.Recovery;
using Identity.Domain.Sessions;
using Identity.Domain.Users;
using Microsoft.EntityFrameworkCore;

namespace Identity.Application.Abstractions;

public interface IIdentityDbContext
{
    DbSet<User> Users { get; }

    DbSet<Session> Sessions { get; }

    DbSet<RefreshToken> RefreshTokens { get; }

    DbSet<PasswordResetToken> PasswordResetTokens { get; }

    DbSet<MfaChallenge> MfaChallenges { get; }

    DbSet<AuditEvent> AuditEvents { get; }

    Task<int> SaveChangesAsync(CancellationToken cancellationToken = default);

    Task<T> ExecuteInTransactionAsync<T>(Func<CancellationToken, Task<T>> operation, CancellationToken cancellationToken);

    Task<User?> LockUserAsync(Guid userId, bool includeRecoveryCodes, CancellationToken cancellationToken);

    Task<Session?> LockSessionAsync(Guid sessionId, CancellationToken cancellationToken);

    Task LockAdministratorsAsync(CancellationToken cancellationToken);

    void DiscardChanges();
}
