using System.Net;
using Identity.Api.Resources;
using Identity.Application.Common;
using Identity.Application.Localization;
using Identity.Application.Services;
using Identity.Domain;

namespace Identity.Api.Hosting;

public static class OptionsRegistration
{
    public static void AddApplicationOptions(IServiceCollection services)
    {
        services.AddOptions<SessionLifetimeOptions>().BindConfiguration(SessionLifetimeOptions.SectionName)
            .ValidateLocalized(o => IsValid(() => o.ToPolicy()), ApiMessages.ResourceManager, nameof(ApiMessages.OptionsSession))
            .ValidateOnStart();
        services.AddOptions<LockoutOptions>().BindConfiguration(LockoutOptions.SectionName)
            .ValidateLocalized(o => IsValid(() => o.ToPolicy()), ApiMessages.ResourceManager, nameof(ApiMessages.OptionsLockout))
            .ValidateOnStart();
        services.AddOptions<MfaOptions>().BindConfiguration(MfaOptions.SectionName)
            .ValidateLocalized(
                o => !string.IsNullOrWhiteSpace(o.Issuer) && o.ChallengeMinutes is >= 1 and <= 15 && o.MaxAttempts is >= 1 and <= 10 && o.AllowedTimeStepDrift is >= 0 and <= 2,
                ApiMessages.ResourceManager,
                nameof(ApiMessages.OptionsMfa))
            .ValidateOnStart();
        services.AddOptions<PasswordPolicyOptions>().BindConfiguration(PasswordPolicyOptions.SectionName)
            .ValidateLocalized(o => o.MinLength >= 8 && o.MaxLength >= o.MinLength && o.MaxLength <= 1024, ApiMessages.ResourceManager, nameof(ApiMessages.OptionsPasswordPolicy))
            .ValidateOnStart();
        services.AddOptions<PasswordResetOptions>().BindConfiguration(PasswordResetOptions.SectionName)
            .ValidateLocalized(o => o.TokenMinutes is >= 5 and <= 60 && o.ActivationTokenHours is >= 1 and <= 168, ApiMessages.ResourceManager, nameof(ApiMessages.OptionsPasswordResetLifetimes))
            .ValidateLocalized(
                o => IsLinkTemplate(o.ResetLinkTemplate) && (string.IsNullOrEmpty(o.ActivationLinkTemplate) || IsLinkTemplate(o.ActivationLinkTemplate)),
                ApiMessages.ResourceManager,
                nameof(ApiMessages.OptionsPasswordResetTemplates))
            .ValidateOnStart();
    }

    public static void AddApiOptions(IServiceCollection services)
    {
        services.AddOptions<CookieSettings>().BindConfiguration(CookieSettings.SectionName)
            .ValidateLocalized(o => o.IsValid(out _), ApiMessages.ResourceManager, nameof(ApiMessages.OptionsCookies))
            .ValidateOnStart();
        services.AddOptions<CorsSettings>().BindConfiguration(CorsSettings.SectionName)
            .ValidateLocalized(o => o.IsValid(), ApiMessages.ResourceManager, nameof(ApiMessages.OptionsCors))
            .ValidateOnStart();
        services.AddOptions<ReverseProxySettings>().BindConfiguration(ReverseProxySettings.SectionName)
            .ValidateLocalized(
                o => o.KnownProxies.All(p => IPAddress.TryParse(p, out _)) && o.KnownNetworks.All(n => System.Net.IPNetwork.TryParse(n, out _)) && o.ForwardLimit is >= 1 and <= 5,
                ApiMessages.ResourceManager,
                nameof(ApiMessages.OptionsReverseProxy))
            .ValidateOnStart();
        services.AddOptions<ServiceClientsSettings>().BindConfiguration(ServiceClientsSettings.SectionName)
            .ValidateLocalized(o => o.Clients.All(c => !string.IsNullOrWhiteSpace(c.Id) && c.SecretSha256.Length == 64), ApiMessages.ResourceManager, nameof(ApiMessages.OptionsServiceClients))
            .ValidateOnStart();
        services.AddOptions<InternalEndpointsSettings>().BindConfiguration(InternalEndpointsSettings.SectionName);
        services.AddOptions<WellKnownSettings>().BindConfiguration(WellKnownSettings.SectionName);
        services.AddOptions<DatabaseSettings>().BindConfiguration(DatabaseSettings.SectionName);
    }

    private static bool IsValid(Action validate)
    {
        try
        {
            validate();
            return true;
        }
        catch (DomainException)
        {
            return false;
        }
    }

    private static bool IsLinkTemplate(string? template) =>
        !string.IsNullOrWhiteSpace(template) &&
        template.Contains(PasswordLinks.TokenPlaceholder, StringComparison.Ordinal) &&
        Uri.TryCreate(template.Replace(PasswordLinks.TokenPlaceholder, "t", StringComparison.Ordinal), UriKind.Absolute, out var uri) &&
        uri.Scheme is "https" or "http";
}
