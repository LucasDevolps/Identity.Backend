using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Persistence;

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
