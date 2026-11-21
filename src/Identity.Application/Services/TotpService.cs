using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Domain.Users;
using Microsoft.Extensions.Options;

namespace Identity.Application.Services;

public sealed class TotpService(ISecretProtector protector, IOptions<MfaOptions> options)
{
    public TotpEnrollmentSecret BeginEnrollment(User user)
    {
        var secret = Totp.GenerateSecret();
        user.StartTotpEnrollment(protector.Protect(secret));
        return new TotpEnrollmentSecret(Base32.Encode(secret), Totp.BuildProvisioningUri(options.Value.Issuer, user.Email, secret));
    }

    public IReadOnlyList<string>? TryCompleteEnrollment(User user, string? code, DateTimeOffset now)
    {
        if (user.PendingTotpSecretProtected is null)
        {
            return null;
        }

        var secret = protector.Unprotect(user.PendingTotpSecretProtected);
        if (!Totp.TryVerify(secret, code, now, options.Value.AllowedTimeStepDrift, out var step))
        {
            return null;
        }

        var (plain, codes) = RecoveryCodes.Generate(user.Id, now);
        user.ConfirmTotpEnrollment(step, codes, now);
        return plain;
    }

    public bool VerifyCode(User user, string? code, DateTimeOffset now)
    {
        if (!user.MfaEnabled)
        {
            return false;
        }

        var secret = protector.Unprotect(user.TotpSecretProtected!);
        return Totp.TryVerify(secret, code, now, options.Value.AllowedTimeStepDrift, out var step) && user.TryAcceptTotpTimeStep(step);
    }

    public static bool RedeemRecoveryCode(User user, string? recoveryCode, DateTimeOffset now)
    {
        var normalized = RecoveryCodes.Normalize(recoveryCode);
        return normalized is not null && user.TryRedeemRecoveryCode(code => RecoveryCodes.Matches(code, normalized), now);
    }
}
