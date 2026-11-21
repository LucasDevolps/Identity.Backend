using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Identity.Infrastructure.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261121011945_AddSessionUserAgentAndAuditIndex : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "UserAgent",
            schema: "auth",
            table: "Sessions",
            type: "nvarchar(256)",
            maxLength: 256,
            nullable: true);

        migrationBuilder.CreateIndex(
            name: "IX_AuditEvents_UserId_OccurredAt",
            schema: "auth",
            table: "AuditEvents",
            columns: new[] { "UserId", "OccurredAt" });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropIndex(
            name: "IX_AuditEvents_UserId_OccurredAt",
            schema: "auth",
            table: "AuditEvents");

        migrationBuilder.DropColumn(
            name: "UserAgent",
            schema: "auth",
            table: "Sessions");
    }
}
