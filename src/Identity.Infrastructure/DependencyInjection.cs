using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Identity.Application.Abstractions;
using Identity.Infrastructure.Email;
using Identity.Infrastructure.Persistence;
using Identity.Infrastructure.RateLimiting;
using Identity.Infrastructure.Security;
using Identity.Infrastructure.Telemetry;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace Identity.Infrastructure;

public static partial class DependencyInjection
{
    public const string IdentityConnectionName = "Identity";
    public const string RedisConnectionName = "Redis";

    public static IServiceCollection AddIdentityPersistence(this IServiceCollection services)
    {
        services.AddDbContext<IdentityDbContext>((provider, options) => options.UseSqlServer(
            RequiredConnectionString(provider, IdentityConnectionName),
            sql => sql.MigrationsHistoryTable(IdentityDbContext.MigrationsHistoryTable, IdentityDbContext.Schema).CommandTimeout(30)));
        services.AddScoped<IIdentityDbContext>(provider => provider.GetRequiredService<IdentityDbContext>());
        services.AddOptions<DeploymentOptions>()
            .BindConfiguration(DeploymentOptions.SectionName)
            .Validate(o => DeploymentIdPattern().IsMatch(o.Id), "Deployment:Id is required and must match ^[a-z0-9][a-z0-9-]{1,39}$.")
            .ValidateOnStart();
        services.AddSingleton<IdentityTelemetry>();
        services.AddSingleton<ISecurityTelemetry>(provider => provider.GetRequiredService<IdentityTelemetry>());
        return services;
    }

    public static IServiceCollection AddIdentitySecurity(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<JwtOptions>().BindConfiguration(JwtOptions.SectionName).ValidateOnStart();
        services.AddSingleton<IValidateOptions<JwtOptions>, JwtOptionsValidator>();
        services.AddSingleton(provider => SigningKeyStore.Load(provider.GetRequiredService<IOptions<JwtOptions>>().Value));
        services.AddSingleton<IAccessTokenIssuer, JwtAccessTokenIssuer>();
        services.AddSingleton<IAccessTokenReader, JwtAccessTokenReader>();

        services.AddOptions<PasswordHashingOptions>()
            .BindConfiguration(PasswordHashingOptions.SectionName)
            .Validate(o => o.Iterations >= PasswordHashingOptions.MinimumIterations, "PasswordHashing:Iterations must be at least 100000.")
            .ValidateOnStart();
        services.AddSingleton<IPasswordHashing, PasswordHashing>();

        var dataProtection = services.AddDataProtection().PersistKeysToDbContext<IdentityDbContext>();
        services.AddOptions<DataProtectionOptions>()
            .Configure<IOptions<DeploymentOptions>>((options, deployment) => options.ApplicationDiscriminator = $"identity:{deployment.Value.Id}");
        services.AddOptions<DataProtectionCertificateOptions>()
            .BindConfiguration(DataProtectionCertificateOptions.SectionName)
            .Validate(o => !o.RequireCertificate || !string.IsNullOrWhiteSpace(o.CertificatePath), "DataProtection:CertificatePath is required when DataProtection:RequireCertificate is true.")
            .ValidateOnStart();
        var certificate = configuration.GetSection(DataProtectionCertificateOptions.SectionName).Get<DataProtectionCertificateOptions>();
        if (!string.IsNullOrWhiteSpace(certificate?.CertificatePath))
        {
            var loaded = X509CertificateLoader.LoadPkcs12FromFile(certificate.CertificatePath, certificate.CertificatePassword, X509KeyStorageFlags.DefaultKeySet);
            dataProtection.ProtectKeysWithCertificate(loaded).UnprotectKeysWithAnyCertificate(loaded);
        }

        services.AddSingleton<ISecretProtector, DataProtectionSecretProtector>();
        return services;
    }

    public static IServiceCollection AddIdentityEmail(this IServiceCollection services, bool backgroundDispatch)
    {
        services.AddOptions<SmtpOptions>()
            .BindConfiguration(SmtpOptions.SectionName)
            .Validate(o => !string.IsNullOrWhiteSpace(o.Host) && !string.IsNullOrWhiteSpace(o.From), "Smtp:Host and Smtp:From are required.")
            .ValidateOnStart();
        services.AddSingleton<IEmailSender, SmtpEmailSender>();
        services.AddSingleton<EmailDispatcher>();
        services.AddSingleton<IEmailDispatcher>(provider => provider.GetRequiredService<EmailDispatcher>());
        if (backgroundDispatch)
        {
            services.AddHostedService<EmailDispatchWorker>();
        }

        return services;
    }

    public static IServiceCollection AddIdentityRateLimiting(this IServiceCollection services)
    {
        services.AddOptions<RateLimitingOptions>()
            .BindConfiguration(RateLimitingOptions.SectionName)
            .PostConfigure(options =>
            {
                foreach (var (name, (limit, window)) in RateLimitPolicies.Defaults)
                {
                    options.Policies.TryAdd(name, new RateLimitPolicyOptions { PermitLimit = limit, WindowSeconds = window });
                }
            })
            .Validate(o => o.Policies.Values.All(p => p.PermitLimit is >= 1 and <= 100_000 && p.WindowSeconds is >= 1 and <= 86_400), "RateLimiting policies need PermitLimit 1-100000 and WindowSeconds 1-86400.")
            .ValidateOnStart();
        services.AddSingleton<MemoryRateLimitStore>();
        services.AddSingleton<IConnectionMultiplexer>(provider =>
        {
            var configuration = ConfigurationOptions.Parse(RequiredConnectionString(provider, RedisConnectionName));
            configuration.AbortOnConnectFail = false;
            configuration.ConnectTimeout = 3000;
            configuration.SyncTimeout = 1500;
            configuration.AsyncTimeout = 1500;
            configuration.ConnectRetry = 1;
            configuration.BacklogPolicy = BacklogPolicy.FailFast;
            return ConnectionMultiplexer.Connect(configuration);
        });
        services.AddSingleton<IRateLimitStore>(provider => HasRedis(provider)
            ? ActivatorUtilities.CreateInstance<RedisRateLimitStore>(provider)
            : provider.GetRequiredService<MemoryRateLimitStore>());
        return services;
    }

    public static bool HasRedis(IServiceProvider provider) =>
        !string.IsNullOrWhiteSpace(provider.GetRequiredService<IConfiguration>().GetConnectionString(RedisConnectionName));

    public static string RequiredConnectionString(IServiceProvider provider, string name) =>
        provider.GetRequiredService<IConfiguration>().GetConnectionString(name) is { Length: > 0 } value
            ? value
            : throw new InvalidOperationException($"ConnectionStrings:{name} is required.");

    [GeneratedRegex("^[a-z0-9][a-z0-9-]{1,39}$", RegexOptions.CultureInvariant)]
    private static partial Regex DeploymentIdPattern();
}

public sealed class JwtOptionsValidator : IValidateOptions<JwtOptions>
{
    public ValidateOptionsResult Validate(string? name, JwtOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var failures = new List<string>();
        if (!Uri.TryCreate(options.Issuer, UriKind.Absolute, out _))
        {
            failures.Add("Jwt:Issuer must be an absolute URI.");
        }

        if (options.Audiences.Count == 0 || options.Audiences.Any(string.IsNullOrWhiteSpace))
        {
            failures.Add("Jwt:Audiences needs at least one non-empty audience.");
        }

        if (options.AccessTokenMinutes is < 1 or > 60)
        {
            failures.Add("Jwt:AccessTokenMinutes must be between 1 and 60.");
        }

        if (options.ClockSkewSeconds is < 0 or > 300)
        {
            failures.Add("Jwt:ClockSkewSeconds must be between 0 and 300.");
        }

        try
        {
            SigningKeyStore.Load(options);
        }
        catch (InvalidOperationException exception)
        {
            failures.Add(exception.Message);
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}
