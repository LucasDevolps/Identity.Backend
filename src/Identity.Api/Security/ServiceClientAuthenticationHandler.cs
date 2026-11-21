using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text;
using Identity.Api.Hosting;
using Identity.Api.Resources;
using Identity.Application.Localization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace Identity.Api.Security;

public sealed class ServiceClientAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IOptions<ServiceClientsSettings> clients,
    OperatorLocale locale)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!AuthenticationHeaderValue.TryParse(Request.Headers.Authorization, out var header) ||
            !string.Equals(header.Scheme, "Basic", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrEmpty(header.Parameter))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        string decoded;
        try
        {
            decoded = Encoding.UTF8.GetString(Convert.FromBase64String(header.Parameter));
        }
        catch (FormatException)
        {
            return Task.FromResult(AuthenticateResult.Fail(locale.Text(ApiMessages.ResourceManager, nameof(ApiMessages.AuthMalformedServiceCredentials))));
        }

        var separator = decoded.IndexOf(':', StringComparison.Ordinal);
        if (separator <= 0)
        {
            return Task.FromResult(AuthenticateResult.Fail(locale.Text(ApiMessages.ResourceManager, nameof(ApiMessages.AuthMalformedServiceCredentials))));
        }

        var clientId = decoded[..separator];
        var presented = SHA256.HashData(Encoding.UTF8.GetBytes(decoded[(separator + 1)..]));
        var match = clients.Value.Clients.FirstOrDefault(c => string.Equals(c.Id, clientId, StringComparison.Ordinal));
        var expected = match is null ? new byte[32] : TryDecodeHex(match.SecretSha256);
        if (match is null | !CryptographicOperations.FixedTimeEquals(presented, expected))
        {
            return Task.FromResult(AuthenticateResult.Fail(locale.Text(ApiMessages.ResourceManager, nameof(ApiMessages.AuthInvalidServiceCredentials))));
        }

        var identity = new ClaimsIdentity([new Claim(ServiceClientDefaults.ClientIdClaim, clientId)], ServiceClientDefaults.Scheme, ServiceClientDefaults.ClientIdClaim, null);
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), ServiceClientDefaults.Scheme)));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = StatusCodes.Status401Unauthorized;
        Response.Headers.WWWAuthenticate = "Basic realm=\"identity-internal\"";
        return Task.CompletedTask;
    }

    private static byte[] TryDecodeHex(string value)
    {
        try
        {
            var bytes = Convert.FromHexString(value);
            return bytes.Length == 32 ? bytes : new byte[32];
        }
        catch (FormatException)
        {
            return new byte[32];
        }
    }
}
