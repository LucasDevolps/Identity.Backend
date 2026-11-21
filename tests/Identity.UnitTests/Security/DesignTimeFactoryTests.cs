using Microsoft.EntityFrameworkCore;

namespace Identity.UnitTests.Security;

public sealed class DesignTimeFactoryTests
{
    [Fact]
    public void Design_time_factory_targets_sql_server_with_the_auth_schema()
    {
        using var context = new Identity.Infrastructure.Persistence.DesignTimeDbContextFactory().CreateDbContext([]);

        Assert.Equal("Microsoft.EntityFrameworkCore.SqlServer", context.Database.ProviderName);
        Assert.Equal(Identity.Infrastructure.Persistence.IdentityDbContext.Schema, context.Model.GetDefaultSchema());
        Assert.Equal(2, Identity.Infrastructure.Persistence.MigrationRunner.KnownMigrations().Count);
    }
}
