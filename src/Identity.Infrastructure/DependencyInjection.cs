using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Identity.Application.Abstractions;
using Identity.Application.Localization;
using Identity.Infrastructure.Email;
using Identity.Infrastructure.Persistence;
using Identity.Infrastructure.RateLimiting;
using Identity.Infrastructure.Resources;
using Identity.Infrastructure.Security;
using Identity.Infrastructure.Telemetry;
using Identity.Infrastructure.Turnstile;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace Identity.Infrastructure;

public static partial class DependencyInjection
{
    public const string IdentityConnectionName = "Identity";
    public const string RedisConnectionName = "Redis";

    public static IServiceCollection AddIdentityPersistence(this IServiceCollection services)
    {
        services.AddOperatorLocale();
        services.AddDbContext<IdentityDbContext>((provider, options) => options.UseSqlServer(
            RequiredConnectionString(provider, IdentityConnectionName),
            sql => sql.MigrationsHistoryTable(IdentityDbContext.MigrationsHistoryTable, IdentityDbContext.Schema).CommandTimeout(30)));
        services.AddScoped<IIdentityDbContext>(provider => provider.GetRequiredService<IdentityDbContext>());
        services.AddOptions<DeploymentOptions>()
            .BindConfiguration(DeploymentOptions.SectionName)
            .ValidateLocalized(o => DeploymentIdPattern().IsMatch(o.Id), InfrastructureMessages.ResourceManager, nameof(InfrastructureMessages.OptionsDeploymentId))
            .ValidateOnStart();
        services.AddSingleton<IdentityTelemetry>();
        services.AddSingleton<ISecurityTelemetry>(provider => provider.GetRequiredService<IdentityTelemetry>());
        return services;
    }

    public static IServiceCollection AddIdentitySecurity(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOperatorLocale();
        services.AddOptions<JwtOptions>().BindConfiguration(JwtOptions.SectionName).ValidateOnStart();
        services.AddSingleton<IValidateOptions<JwtOptions>, JwtOptionsValidator>();
        services.AddSingleton(provider => SigningKeyStore.Load(provider.GetRequiredService<IOptions<JwtOptions>>().Value, provider.GetRequiredService<OperatorLocale>().Culture));
        services.AddSingleton<IAccessTokenIssuer, JwtAccessTokenIssuer>();
        services.AddSingleton<IAccessTokenReader, JwtAccessTokenReader>();

        services.AddOptions<PasswordHashingOptions>()
            .BindConfiguration(PasswordHashingOptions.SectionName)
            .ValidateLocalized(o => o.Iterations >= PasswordHashingOptions.MinimumIterations, InfrastructureMessages.ResourceManager, nameof(InfrastructureMessages.OptionsPasswordHashingIterations))
            .ValidateOnStart();
        services.AddSingleton<IPasswordHashing, PasswordHashing>();

        var dataProtection = services.AddDataProtection().PersistKeysToDbContext<IdentityDbContext>();
        services.AddOptions<DataProtectionOptions>()
            .Configure<IOptions<DeploymentOptions>>((options, deployment) => options.ApplicationDiscriminator = $"identity:{deployment.Value.Id}");
        services.AddOptions<DataProtectionCertificateOptions>()
            .BindConfiguration(DataProtectionCertificateOptions.SectionName)
            .ValidateLocalized(o => !o.RequireCertificate || !string.IsNullOrWhiteSpace(o.CertificatePath), InfrastructureMessages.ResourceManager, nameof(InfrastructureMessages.OptionsDataProtectionCertificate))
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
            .ValidateLocalized(o => !string.IsNullOrWhiteSpace(o.Host) && !string.IsNullOrWhiteSpace(o.From), InfrastructureMessages.ResourceManager, nameof(InfrastructureMessages.OptionsSmtpRequired))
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
        services.AddOperatorLocale();
        services.AddOptions<RateLimitingOptions>()
            .BindConfiguration(RateLimitingOptions.SectionName)
            .PostConfigure(options =>
            {
                foreach (var (name, (limit, window)) in RateLimitPolicies.Defaults)
                {
                    options.Policies.TryAdd(name, new RateLimitPolicyOptions { PermitLimit = limit, WindowSeconds = window });
                }

                foreach (var (name, mode) in RateLimitPolicies.DefaultFailureModes)
                {
                    if (options.Policies.TryGetValue(name, out var policy))
                    {
                        policy.RedisFailureMode ??= mode;
                    }
                }
            })
            .ValidateOnStart();
        services.AddSingleton<IValidateOptions<RateLimitingOptions>, RateLimitingOptionsValidator>();
        services.AddSingleton<RateLimitPartitioner>();
        AddRedis(services);
        services.AddSingleton<IRateLimitStore, RedisRateLimitStore>();
        return services;
    }

    public static IServiceCollection AddIdentityTurnstile(this IServiceCollection services)
    {
        services.AddOperatorLocale();
        services.AddOptions<TurnstileOptions>().BindConfiguration(TurnstileOptions.SectionName).ValidateOnStart();
        services.AddSingleton<IValidateOptions<TurnstileOptions>, TurnstileOptionsValidator>();
        AddRedis(services);
        services.AddSingleton<TurnstileReplayGuard>();
        services.AddHttpClient<ITurnstileVerifier, TurnstileVerifier>(client => client.Timeout = Timeout.InfiniteTimeSpan);
        return services;
    }

    public static string RequiredConnectionString(IServiceProvider provider, string name) =>
        provider.GetRequiredService<IConfiguration>().GetConnectionString(name) is { Length: > 0 } value
            ? value
            : throw new InvalidOperationException(provider.GetRequiredService<OperatorLocale>().Format(InfrastructureMessages.ResourceManager, nameof(InfrastructureMessages.ConnectionStringRequired), name));

    private static void AddRedis(IServiceCollection services) =>
        services.TryAddSingleton<IConnectionMultiplexer>(provider =>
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

    [GeneratedRegex("^[a-z0-9][a-z0-9-]{1,39}$", RegexOptions.CultureInvariant)]
    private static partial Regex DeploymentIdPattern();
}
