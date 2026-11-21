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
