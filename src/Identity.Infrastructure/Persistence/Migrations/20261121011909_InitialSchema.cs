using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Identity.Infrastructure.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261121011909_InitialSchema : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.EnsureSchema(
            name: "auth");

        migrationBuilder.CreateTable(
            name: "AuditEvents",
            schema: "auth",
            columns: table => new
            {
                Id = table.Column<long>(type: "bigint", nullable: false)
                    .Annotation("SqlServer:Identity", "1, 1"),
                OccurredAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                EventType = table.Column<string>(type: "varchar(64)", unicode: false, maxLength: 64, nullable: false),
                Outcome = table.Column<string>(type: "varchar(64)", unicode: false, maxLength: 64, nullable: false),
                UserId = table.Column<Guid>(type: "uniqueidentifier", nullable: true),
                SessionId = table.Column<Guid>(type: "uniqueidentifier", nullable: true),
                ActorUserId = table.Column<Guid>(type: "uniqueidentifier", nullable: true),
                IpAddress = table.Column<string>(type: "varchar(45)", unicode: false, maxLength: 45, nullable: true),
                TraceId = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: true),
                Detail = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AuditEvents", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "DataProtectionKeys",
            schema: "auth",
            columns: table => new
            {
                Id = table.Column<int>(type: "int", nullable: false)
                    .Annotation("SqlServer:Identity", "1, 1"),
                FriendlyName = table.Column<string>(type: "nvarchar(max)", nullable: true),
                Xml = table.Column<string>(type: "nvarchar(max)", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_DataProtectionKeys", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Users",
            schema: "auth",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                Email = table.Column<string>(type: "nvarchar(254)", maxLength: 254, nullable: false),
                NormalizedEmail = table.Column<string>(type: "nvarchar(254)", maxLength: 254, nullable: false),
                DisplayName = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: false),
                PasswordHash = table.Column<string>(type: "varchar(512)", unicode: false, maxLength: 512, nullable: true),
                Status = table.Column<int>(type: "int", nullable: false),
                IsAdministrator = table.Column<bool>(type: "bit", nullable: false),
                SecurityStamp = table.Column<long>(type: "bigint", nullable: false),
                FailedLoginCount = table.Column<int>(type: "int", nullable: false),
                LastFailedLoginAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                LockoutEndsAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                TotpSecretProtected = table.Column<string>(type: "varchar(1024)", unicode: false, maxLength: 1024, nullable: true),
                PendingTotpSecretProtected = table.Column<string>(type: "varchar(1024)", unicode: false, maxLength: 1024, nullable: true),
                MfaEnabledAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                LastTotpTimeStep = table.Column<long>(type: "bigint", nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                LastLoginAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                PasswordChangedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                DisabledAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                RowVersion = table.Column<byte[]>(type: "rowversion", rowVersion: true, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Users", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "MfaChallenges",
            schema: "auth",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                UserId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                TokenHash = table.Column<byte[]>(type: "binary(32)", nullable: false),
                Kind = table.Column<int>(type: "int", nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                ExpiresAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                Attempts = table.Column<int>(type: "int", nullable: false),
                ConsumedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                SecurityStampAtIssue = table.Column<long>(type: "bigint", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_MfaChallenges", x => x.Id);
                table.ForeignKey(
                    name: "FK_MfaChallenges_Users_UserId",
                    column: x => x.UserId,
                    principalSchema: "auth",
                    principalTable: "Users",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "PasswordResetTokens",
            schema: "auth",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                UserId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                TokenHash = table.Column<byte[]>(type: "binary(32)", nullable: false),
                Purpose = table.Column<int>(type: "int", nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                ExpiresAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                ConsumedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                SecurityStampAtIssue = table.Column<long>(type: "bigint", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_PasswordResetTokens", x => x.Id);
                table.ForeignKey(
                    name: "FK_PasswordResetTokens_Users_UserId",
                    column: x => x.UserId,
                    principalSchema: "auth",
                    principalTable: "Users",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "RecoveryCodes",
            schema: "auth",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                UserId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                Salt = table.Column<byte[]>(type: "binary(16)", nullable: false),
                Hash = table.Column<byte[]>(type: "binary(32)", nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                UsedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_RecoveryCodes", x => x.Id);
                table.ForeignKey(
                    name: "FK_RecoveryCodes_Users_UserId",
                    column: x => x.UserId,
                    principalSchema: "auth",
                    principalTable: "Users",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "Sessions",
            schema: "auth",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                UserId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                LastRefreshedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                AbsoluteExpiresAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                IdleTimeoutSeconds = table.Column<int>(type: "int", nullable: false),
                RevokedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                RevocationReason = table.Column<string>(type: "varchar(64)", unicode: false, maxLength: 64, nullable: true),
                SecurityStamp = table.Column<long>(type: "bigint", nullable: false),
                CurrentGeneration = table.Column<int>(type: "int", nullable: false),
                LastRotatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                AuthenticationMethods = table.Column<string>(type: "varchar(64)", unicode: false, maxLength: 64, nullable: false),
                RowVersion = table.Column<byte[]>(type: "rowversion", rowVersion: true, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Sessions", x => x.Id);
                table.ForeignKey(
                    name: "FK_Sessions_Users_UserId",
                    column: x => x.UserId,
                    principalSchema: "auth",
                    principalTable: "Users",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "RefreshTokens",
            schema: "auth",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                SessionId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                TokenHash = table.Column<byte[]>(type: "binary(32)", nullable: false),
                Generation = table.Column<int>(type: "int", nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                ConsumedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_RefreshTokens", x => x.Id);
                table.ForeignKey(
                    name: "FK_RefreshTokens_Sessions_SessionId",
                    column: x => x.SessionId,
                    principalSchema: "auth",
                    principalTable: "Sessions",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateIndex(
            name: "IX_AuditEvents_OccurredAt",
            schema: "auth",
            table: "AuditEvents",
            column: "OccurredAt");

        migrationBuilder.CreateIndex(
            name: "IX_MfaChallenges_ExpiresAt",
            schema: "auth",
            table: "MfaChallenges",
            column: "ExpiresAt");

        migrationBuilder.CreateIndex(
            name: "IX_MfaChallenges_TokenHash",
            schema: "auth",
            table: "MfaChallenges",
            column: "TokenHash",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_MfaChallenges_UserId",
            schema: "auth",
            table: "MfaChallenges",
            column: "UserId");

        migrationBuilder.CreateIndex(
            name: "IX_PasswordResetTokens_ExpiresAt",
            schema: "auth",
            table: "PasswordResetTokens",
            column: "ExpiresAt");

        migrationBuilder.CreateIndex(
            name: "IX_PasswordResetTokens_TokenHash",
            schema: "auth",
            table: "PasswordResetTokens",
            column: "TokenHash",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_PasswordResetTokens_UserId",
            schema: "auth",
            table: "PasswordResetTokens",
            column: "UserId");

        migrationBuilder.CreateIndex(
            name: "IX_RecoveryCodes_UserId",
            schema: "auth",
            table: "RecoveryCodes",
            column: "UserId");

        migrationBuilder.CreateIndex(
            name: "IX_RefreshTokens_SessionId",
            schema: "auth",
            table: "RefreshTokens",
            column: "SessionId");

        migrationBuilder.CreateIndex(
            name: "IX_RefreshTokens_TokenHash",
            schema: "auth",
            table: "RefreshTokens",
            column: "TokenHash",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_Sessions_AbsoluteExpiresAt",
            schema: "auth",
            table: "Sessions",
            column: "AbsoluteExpiresAt");

        migrationBuilder.CreateIndex(
            name: "IX_Sessions_UserId_RevokedAt",
            schema: "auth",
            table: "Sessions",
            columns: new[] { "UserId", "RevokedAt" });

        migrationBuilder.CreateIndex(
            name: "IX_Users_IsAdministrator_Status",
            schema: "auth",
            table: "Users",
            columns: new[] { "IsAdministrator", "Status" });

        migrationBuilder.CreateIndex(
            name: "IX_Users_NormalizedEmail",
            schema: "auth",
            table: "Users",
            column: "NormalizedEmail",
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "AuditEvents",
            schema: "auth");

        migrationBuilder.DropTable(
            name: "DataProtectionKeys",
            schema: "auth");

        migrationBuilder.DropTable(
            name: "MfaChallenges",
            schema: "auth");

        migrationBuilder.DropTable(
            name: "PasswordResetTokens",
            schema: "auth");

        migrationBuilder.DropTable(
            name: "RecoveryCodes",
            schema: "auth");

        migrationBuilder.DropTable(
            name: "RefreshTokens",
            schema: "auth");

        migrationBuilder.DropTable(
            name: "Sessions",
            schema: "auth");

        migrationBuilder.DropTable(
            name: "Users",
            schema: "auth");
    }
}
