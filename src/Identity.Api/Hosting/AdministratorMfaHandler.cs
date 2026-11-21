using Identity.Application.Common;
using Identity.Application.Services;
using Identity.Infrastructure.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;

namespace Identity.Api.Hosting;

public sealed class AdministratorMfaHandler(IOptions<MfaOptions> options) : AuthorizationHandler<AdministratorMfaRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, AdministratorMfaRequirement requirement)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (!options.Value.RequiredForAdministrators ||
            context.User.FindAll(IdentityClaims.AuthenticationMethods).Any(c => c.Value == AuthenticationMethods.MultiFactor))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}
