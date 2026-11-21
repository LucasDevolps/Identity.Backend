using System.Data;
using Identity.Application.Abstractions;
using Identity.Domain.Auditing;
using Identity.Domain.Mfa;
using Identity.Domain.Recovery;
using Identity.Domain.Sessions;
using Identity.Domain.Users;
using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Persistence;

public sealed class IdentityDbContext(DbContextOptions<IdentityDbContext> options)
    : DbContext(options), IIdentityDbContext, IDataProtectionKeyContext
{
    public const string Schema = "auth";
    public const string MigrationsHistoryTable = "__EFMigrationsHistory";

    public DbSet<User> Users => Set<User>();

    public DbSet<Session> Sessions => Set<Session>();

    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();

    public DbSet<PasswordResetToken> PasswordResetTokens => Set<PasswordResetToken>();

    public DbSet<MfaChallenge> MfaChallenges => Set<MfaChallenge>();

    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();

    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();

    public async Task<T> ExecuteInTransactionAsync<T>(Func<CancellationToken, Task<T>> operation, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(operation);
        if (Database.CurrentTransaction is not null)
        {
            return await operation(cancellationToken);
        }

        await using var transaction = await Database.BeginTransactionAsync(IsolationLevel.ReadCommitted, cancellationToken);
        var result = await operation(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return result;
    }

    public async Task<User?> LockUserAsync(Guid userId, bool includeRecoveryCodes, CancellationToken cancellationToken)
    {
        var user = await Users
            .FromSql($"SELECT * FROM [auth].[Users] WITH (UPDLOCK, ROWLOCK) WHERE [Id] = {userId}")
            .SingleOrDefaultAsync(cancellationToken);
        if (user is null)
        {
            return null;
        }

        await Entry(user).ReloadAsync(cancellationToken);
        if (includeRecoveryCodes)
        {
            await Entry(user).Collection(u => u.RecoveryCodes).LoadAsync(cancellationToken);
        }

        return user;
    }

    public async Task<Session?> LockSessionAsync(Guid sessionId, CancellationToken cancellationToken)
    {
        var session = await Sessions
            .FromSql($"SELECT * FROM [auth].[Sessions] WITH (UPDLOCK, ROWLOCK) WHERE [Id] = {sessionId}")
            .SingleOrDefaultAsync(cancellationToken);
        if (session is not null)
        {
            await Entry(session).ReloadAsync(cancellationToken);
        }

        return session;
    }

    public Task LockAdministratorsAsync(CancellationToken cancellationToken) =>
        Database.ExecuteSqlRawAsync(
            """
            DECLARE @result int;
            EXEC @result = sp_getapplock @Resource = N'identity:administrators', @LockMode = N'Exclusive', @LockOwner = N'Transaction', @LockTimeout = 15000;
            IF @result < 0 THROW 51000, N'Could not acquire the administrators lock.', 1;
            """,
            cancellationToken);

    public void DiscardChanges() => ChangeTracker.Clear();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(IdentityDbContext).Assembly);
    }
}
