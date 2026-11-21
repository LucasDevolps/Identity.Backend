using Identity.Application.Localization;
using Identity.Infrastructure.Resources;
using Microsoft.AspNetCore.Localization;
using Microsoft.Extensions.Options;

namespace Identity.Api.Hosting;

public static class LocalizationRegistration
{
    public static void AddRequestLocalization(IServiceCollection services)
    {
        services.AddOptions<LocalizationOptions>().BindConfiguration(LocalizationOptions.SectionName)
            .ValidateLocalized(o => o.IsValid(), InfrastructureMessages.ResourceManager, nameof(InfrastructureMessages.OptionsLocalizationCulture))
            .ValidateOnStart();
        services.AddOptions<RequestLocalizationOptions>().Configure<IOptions<LocalizationOptions>>((options, localization) =>
        {
            var cultures = SupportedCultures.All.ToList();
            options.DefaultRequestCulture = new RequestCulture(SupportedCultures.ResolveOrDefault(localization.Value.DefaultCulture));
            options.SupportedCultures = cultures;
            options.SupportedUICultures = cultures;
            options.FallBackToParentCultures = true;
            options.FallBackToParentUICultures = true;
            options.ApplyCurrentCultureToResponseHeaders = true;
            options.RequestCultureProviders = [new AcceptLanguageHeaderRequestCultureProvider()];
        });
    }
}
