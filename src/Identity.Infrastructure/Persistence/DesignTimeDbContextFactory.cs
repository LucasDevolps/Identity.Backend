using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace Identity.Infrastructure.Persistence;

public sealed class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<IdentityDbContext>
{
    public const string ConnectionVariable = "IDENTITY_DESIGN_TIME_CONNECTION";

    public IdentityDbContext CreateDbContext(string[] args)
    {
        var connection = Environment.GetEnvironmentVariable(ConnectionVariable)
            ?? "Server=localhost;Database=IdentityDesignTime;Integrated Security=false;User ID=design;Password=not-used;TrustServerCertificate=True";
        return new IdentityDbContext(SqlServerSetup.Configure(new DbContextOptionsBuilder<IdentityDbContext>(), connection).Options);
    }
}

public static class SqlServerSetup
{
    public static DbContextOptionsBuilder<IdentityDbContext> Configure(DbContextOptionsBuilder<IdentityDbContext> builder, string connectionString)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.UseSqlServer(
            connectionString,
            sql => sql.MigrationsHistoryTable(IdentityDbContext.MigrationsHistoryTable, IdentityDbContext.Schema).CommandTimeout(30));
    }

    public static DbContextOptionsBuilder<IdentityDbContext> Configure(DbContextOptionsBuilder<IdentityDbContext> builder, System.Data.Common.DbConnection connection)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.UseSqlServer(
            connection,
            sql => sql.MigrationsHistoryTable(IdentityDbContext.MigrationsHistoryTable, IdentityDbContext.Schema).CommandTimeout(120));
    }
}
