using Identity.Application.Abstractions;
using Identity.Application.Common;
using Identity.Application.Security;
using Identity.Domain.Mfa;
using Identity.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Identity.Application.Services;

public sealed record IssuedChallenge(string Token, DateTimeOffset ExpiresAt);

public sealed record TotpEnrollmentSecret(string Secret, string ProvisioningUri);

public sealed record ChallengeContext(MfaChallenge Challenge, User User);

public sealed class MfaChallengeService(IIdentityDbContext db, IOptions<MfaOptions> options)
{
    public IssuedChallenge Issue(User user, MfaChallengeKind kind, DateTimeOffset now)
    {
        var (raw, hash) = OpaqueToken.Create();
        var challenge = MfaChallenge.Issue(user, hash, kind, TimeSpan.FromMinutes(options.Value.ChallengeMinutes), now);
        db.MfaChallenges.Add(challenge);
        return new IssuedChallenge(raw, challenge.ExpiresAt);
    }

    public async Task<ChallengeContext?> LockAsync(string? rawToken, CancellationToken cancellationToken)
    {
        if (!OpaqueToken.TryHash(rawToken, out var hash))
        {
            return null;
        }

        var userId = await db.MfaChallenges.AsNoTracking()
            .Where(c => c.TokenHash == hash)
            .Select(c => (Guid?)c.UserId)
            .SingleOrDefaultAsync(cancellationToken);
        if (userId is null)
        {
            return null;
        }

        var user = await db.LockUserAsync(userId.Value, includeRecoveryCodes: true, cancellationToken);
        var challenge = await db.MfaChallenges.SingleAsync(c => c.TokenHash == hash, cancellationToken);
        return user is null ? null : new ChallengeContext(challenge, user);
    }
}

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
