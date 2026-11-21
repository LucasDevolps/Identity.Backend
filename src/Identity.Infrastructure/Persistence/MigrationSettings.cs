namespace Identity.Infrastructure.Persistence;

public sealed record MigrationSettings(TimeSpan WaitTimeout, TimeSpan LockTimeout, string? TargetMigration = null);
