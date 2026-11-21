using Identity.Application.Security;
using Identity.Application.Services;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.Application;

public static class DependencyInjection
{
    public static IServiceCollection AddIdentityApplication(this IServiceCollection services)
    {
        services.AddSingleton<PasswordPolicy>();
        services.AddSingleton<PasswordLinks>();
        services.AddSingleton<EmailComposer>();
        services.AddScoped<AuditTrail>();
        services.AddScoped<SessionIssuer>();
        services.AddScoped<SessionRevoker>();
        services.AddScoped<MfaChallengeService>();
        services.AddScoped<TotpService>();
        services.AddScoped<Features.Administration.UserProvisioning>();

        var handlers = typeof(DependencyInjection).Assembly.GetTypes()
            .Where(t => t is { IsClass: true, IsAbstract: false, IsPublic: true } && t.Name.EndsWith("Handler", StringComparison.Ordinal));
        foreach (var handler in handlers)
        {
            services.AddScoped(handler);
        }

        return services;
    }
}
