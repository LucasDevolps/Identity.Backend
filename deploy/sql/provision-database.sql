SET NOCOUNT ON;
SET XACT_ABORT ON;

IF DB_ID(N'$(DatabaseName)') IS NULL
BEGIN
    DECLARE @createDatabase nvarchar(max) = N'CREATE DATABASE ' + QUOTENAME(N'$(DatabaseName)') + N';';
    EXEC (@createDatabase);
END;

IF EXISTS (SELECT 1 FROM sys.databases WHERE name = N'$(DatabaseName)' AND is_read_committed_snapshot_on = 0)
BEGIN
    DECLARE @snapshot nvarchar(max) = N'ALTER DATABASE ' + QUOTENAME(N'$(DatabaseName)') + N' SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;';
    EXEC (@snapshot);
END;
GO

DECLARE @login sysname;
DECLARE @password nvarchar(256);
DECLARE @sql nvarchar(max);
DECLARE @logins TABLE (LoginName sysname, LoginPassword nvarchar(256));
INSERT INTO @logins VALUES (N'$(MigratorLogin)', N'$(MigratorPassword)'), (N'$(AppLogin)', N'$(AppPassword)');

DECLARE login_cursor CURSOR LOCAL FAST_FORWARD FOR SELECT LoginName, LoginPassword FROM @logins;
OPEN login_cursor;
FETCH NEXT FROM login_cursor INTO @login, @password;
WHILE @@FETCH_STATUS = 0
BEGIN
    IF @login IN (N'sa', N'') OR IS_SRVROLEMEMBER(N'sysadmin', @login) = 1
        THROW 51001, N'The migrator and runtime logins must be dedicated, non-sysadmin logins.', 1;

    IF SUSER_ID(@login) IS NULL
        SET @sql = N'CREATE LOGIN ' + QUOTENAME(@login) + N' WITH PASSWORD = ' + QUOTENAME(@password, '''') +
                   N', CHECK_POLICY = ON, DEFAULT_DATABASE = ' + QUOTENAME(N'$(DatabaseName)') + N';';
    ELSE
        SET @sql = N'ALTER LOGIN ' + QUOTENAME(@login) + N' WITH PASSWORD = ' + QUOTENAME(@password, '''') + N';';
    EXEC (@sql);
    FETCH NEXT FROM login_cursor INTO @login, @password;
END;
CLOSE login_cursor;
DEALLOCATE login_cursor;
GO

USE [$(DatabaseName)];
GO

IF SCHEMA_ID(N'auth') IS NULL
    EXEC (N'CREATE SCHEMA [auth] AUTHORIZATION [dbo];');

IF DATABASE_PRINCIPAL_ID(N'$(MigratorLogin)') IS NULL
    EXEC (N'CREATE USER ' + N'[$(MigratorLogin)]' + N' FOR LOGIN ' + N'[$(MigratorLogin)]' + N' WITH DEFAULT_SCHEMA = [auth];');

IF DATABASE_PRINCIPAL_ID(N'$(AppLogin)') IS NULL
    EXEC (N'CREATE USER ' + N'[$(AppLogin)]' + N' FOR LOGIN ' + N'[$(AppLogin)]' + N' WITH DEFAULT_SCHEMA = [auth];');

IF DATABASE_PRINCIPAL_ID(N'identity_migrator_role') IS NULL
    CREATE ROLE [identity_migrator_role] AUTHORIZATION [dbo];

IF DATABASE_PRINCIPAL_ID(N'identity_runtime_role') IS NULL
    CREATE ROLE [identity_runtime_role] AUTHORIZATION [dbo];

GRANT CREATE TABLE, CREATE VIEW, CREATE PROCEDURE, CREATE FUNCTION TO [identity_migrator_role];
GRANT CONTROL ON SCHEMA::[auth] TO [identity_migrator_role];
GRANT SELECT, INSERT, UPDATE, DELETE ON SCHEMA::[auth] TO [identity_runtime_role];

IF IS_ROLEMEMBER(N'identity_migrator_role', N'$(MigratorLogin)') = 0
    EXEC (N'ALTER ROLE [identity_migrator_role] ADD MEMBER [$(MigratorLogin)];');

IF IS_ROLEMEMBER(N'identity_runtime_role', N'$(AppLogin)') = 0
    EXEC (N'ALTER ROLE [identity_runtime_role] ADD MEMBER [$(AppLogin)];');

IF EXISTS (
    SELECT 1
    FROM sys.database_role_members AS members
    JOIN sys.database_principals AS roles ON roles.principal_id = members.role_principal_id
    JOIN sys.database_principals AS users ON users.principal_id = members.member_principal_id
    WHERE users.name IN (N'$(MigratorLogin)', N'$(AppLogin)')
      AND roles.name IN (N'db_owner', N'db_securityadmin', N'db_accessadmin', N'db_ddladmin'))
    THROW 51002, N'The identity logins must not belong to fixed administrative database roles.', 1;

PRINT N'Identity database provisioned.';
GO
