using Identity.Domain.Auditing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Identity.Infrastructure.Persistence;

internal sealed class AuditEventConfiguration : IEntityTypeConfiguration<AuditEvent>
{
    public void Configure(EntityTypeBuilder<AuditEvent> builder)
    {
        builder.ToTable("AuditEvents");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.Id).UseIdentityColumn();
        builder.Property(e => e.EventType).HasMaxLength(64).IsUnicode(false).IsRequired();
        builder.Property(e => e.Outcome).HasMaxLength(64).IsUnicode(false).IsRequired();
        builder.Property(e => e.IpAddress).HasMaxLength(45).IsUnicode(false);
        builder.Property(e => e.TraceId).HasMaxLength(32).IsUnicode(false);
        builder.Property(e => e.Detail).HasMaxLength(AuditEvent.DetailMaxLength);
        builder.HasIndex(e => e.OccurredAt);
        builder.HasIndex(e => new { e.UserId, e.OccurredAt });
    }
}
