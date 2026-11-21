using System.Net;
using Microsoft.AspNetCore.Builder;

namespace Identity.IntegrationTests.Infrastructure;

internal sealed class RemoteIpStartupFilter : Microsoft.AspNetCore.Hosting.IStartupFilter
{
    public Action<Microsoft.AspNetCore.Builder.IApplicationBuilder> Configure(Action<Microsoft.AspNetCore.Builder.IApplicationBuilder> next) => app =>
    {
        app.Use((Microsoft.AspNetCore.Http.HttpContext context, Microsoft.AspNetCore.Http.RequestDelegate nextMiddleware) =>
        {
            var header = context.Request.Headers[IdentityApiFactory.RemoteIpHeader].ToString();
            context.Connection.RemoteIpAddress = IPAddress.Parse(string.IsNullOrEmpty(header) ? IdentityApiFactory.DefaultRemoteIp : header);
            return nextMiddleware(context);
        });
        next(app);
    };
}
