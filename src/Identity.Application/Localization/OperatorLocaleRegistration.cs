using System.Resources;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Identity.Application.Localization;

public static class OperatorLocaleRegistration
{
    public static IServiceCollection AddOperatorLocale(this IServiceCollection services)
    {
        services.TryAddSingleton(provider => OperatorLocale.FromName(provider.GetRequiredService<IConfiguration>()[OperatorLocale.ConfigurationKey]));
        return services;
    }

    public static OptionsBuilder<TOptions> ValidateLocalized<TOptions>(
        this OptionsBuilder<TOptions> builder,
        Func<TOptions, bool> validation,
        ResourceManager resources,
        string messageName)
        where TOptions : class
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Services.AddOperatorLocale();
        builder.Services.AddSingleton<IValidateOptions<TOptions>>(provider =>
            new ValidateOptions<TOptions>(builder.Name, validation, provider.GetRequiredService<OperatorLocale>().Text(resources, messageName)));
        return builder;
    }
}
