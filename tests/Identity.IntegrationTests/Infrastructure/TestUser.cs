using Identity.Application.Security;

namespace Identity.IntegrationTests.Infrastructure;

public sealed record TestUser(Guid Id, string Email, string Password, byte[]? TotpSecret, IReadOnlyList<string> RecoveryCodes)
{
    public string TotpCode(DateTimeOffset now) => Totp.Compute(TotpSecret!, Totp.TimeStepAt(now));
}
