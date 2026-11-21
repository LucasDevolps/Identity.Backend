using System.Globalization;
using Identity.Domain.Resources;

namespace Identity.Domain.Users;

public sealed class User
{
    public const int DisplayNameMaxLength = 100;

    private readonly List<RecoveryCode> _recoveryCodes = [];

    private User()
    {
    }

    public Guid Id { get; private set; }

    public string Email { get; private set; } = string.Empty;

    public string NormalizedEmail { get; private set; } = string.Empty;

    public string DisplayName { get; private set; } = string.Empty;

    public string? PasswordHash { get; private set; }

    public UserStatus Status { get; private set; }

    public bool IsAdministrator { get; private set; }

    public long SecurityStamp { get; private set; }

    public int FailedLoginCount { get; private set; }

    public DateTimeOffset? LastFailedLoginAt { get; private set; }

    public DateTimeOffset? LockoutEndsAt { get; private set; }

    public string? TotpSecretProtected { get; private set; }

    public string? PendingTotpSecretProtected { get; private set; }

    public DateTimeOffset? MfaEnabledAt { get; private set; }

    public long LastTotpTimeStep { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset? LastLoginAt { get; private set; }

    public DateTimeOffset? PasswordChangedAt { get; private set; }

    public DateTimeOffset? DisabledAt { get; private set; }

    public byte[] RowVersion { get; private set; } = [];

    public IReadOnlyCollection<RecoveryCode> RecoveryCodes => _recoveryCodes;

    public bool IsActive => Status == UserStatus.Active;

    public bool HasPassword => PasswordHash is not null;

    public bool MfaEnabled => MfaEnabledAt is not null && TotpSecretProtected is not null;

    public int RemainingRecoveryCodes => _recoveryCodes.Count(c => !c.IsUsed);

    public static User Create(EmailAddress email, string displayName, bool isAdministrator, DateTimeOffset now)
    {
        var name = displayName?.Trim() ?? string.Empty;
        if (name.Length is 0 or > DisplayNameMaxLength)
        {
            throw new DomainException("invalid_display_name", string.Format(CultureInfo.CurrentCulture, DomainMessages.DisplayNameLength, DisplayNameMaxLength));
        }

        return new User
        {
            Id = Guid.CreateVersion7(now),
            Email = email.Value,
            NormalizedEmail = email.Normalized,
            DisplayName = name,
            Status = UserStatus.Active,
            IsAdministrator = isAdministrator,
            SecurityStamp = 1,
            CreatedAt = now,
        };
    }

    public bool IsLockedOut(DateTimeOffset now) => LockoutEndsAt is { } end && end > now;

    public bool RecordFailedLogin(LockoutPolicy policy, DateTimeOffset now)
    {
        if (IsLockedOut(now))
        {
            return false;
        }

        var windowExpired = LastFailedLoginAt is null || LastFailedLoginAt <= now - policy.FailureWindow;
        var lockoutElapsed = LockoutEndsAt is not null && LockoutEndsAt <= now;
        FailedLoginCount = windowExpired || lockoutElapsed ? 1 : FailedLoginCount + 1;
        LastFailedLoginAt = now;
        LockoutEndsAt = null;

        if (FailedLoginCount < policy.MaxFailedAttempts)
        {
            return false;
        }

        LockoutEndsAt = now + policy.LockoutDuration;
        return true;
    }

    public void ResetFailedLogins()
    {
        FailedLoginCount = 0;
        LastFailedLoginAt = null;
        LockoutEndsAt = null;
    }

    public void MarkSignedIn(DateTimeOffset now) => LastLoginAt = now;

    public void SetPassword(string passwordHash, DateTimeOffset now)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(passwordHash);
        PasswordHash = passwordHash;
        PasswordChangedAt = now;
        FailedLoginCount = 0;
        LastFailedLoginAt = null;
        LockoutEndsAt = null;
        RotateSecurityStamp();
    }

    public void UpgradePasswordHash(string passwordHash)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(passwordHash);
        PasswordHash = passwordHash;
    }

    public void Disable(DateTimeOffset now)
    {
        if (Status == UserStatus.Disabled)
        {
            return;
        }

        Status = UserStatus.Disabled;
        DisabledAt = now;
        RotateSecurityStamp();
    }

    public void Enable()
    {
        if (Status == UserStatus.Active)
        {
            return;
        }

        Status = UserStatus.Active;
        DisabledAt = null;
        FailedLoginCount = 0;
        LastFailedLoginAt = null;
        LockoutEndsAt = null;
        RotateSecurityStamp();
    }

    public void RevokeAllSessions() => RotateSecurityStamp();

    public void StartTotpEnrollment(string protectedSecret)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(protectedSecret);
        if (MfaEnabled)
        {
            throw new DomainException("mfa_already_enabled", DomainMessages.MfaAlreadyEnabled);
        }

        PendingTotpSecretProtected = protectedSecret;
    }

    public void ConfirmTotpEnrollment(long timeStep, IEnumerable<RecoveryCode> recoveryCodes, DateTimeOffset now)
    {
        if (PendingTotpSecretProtected is null)
        {
            throw new DomainException("mfa_enrollment_not_started", DomainMessages.MfaEnrollmentNotStarted);
        }

        TotpSecretProtected = PendingTotpSecretProtected;
        PendingTotpSecretProtected = null;
        MfaEnabledAt = now;
        LastTotpTimeStep = timeStep;
        ReplaceRecoveryCodes(recoveryCodes);
    }

    public bool TryAcceptTotpTimeStep(long timeStep)
    {
        if (timeStep <= LastTotpTimeStep)
        {
            return false;
        }

        LastTotpTimeStep = timeStep;
        return true;
    }

    public bool TryRedeemRecoveryCode(Func<RecoveryCode, bool> matches, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(matches);
        var code = _recoveryCodes.FirstOrDefault(c => !c.IsUsed && matches(c));
        if (code is null)
        {
            return false;
        }

        code.MarkUsed(now);
        return true;
    }

    public void ReplaceRecoveryCodes(IEnumerable<RecoveryCode> recoveryCodes)
    {
        var codes = recoveryCodes.ToList();
        if (codes.Count == 0 || codes.Any(c => c.UserId != Id))
        {
            throw new DomainException("invalid_recovery_codes", DomainMessages.RecoveryCodesOwnership);
        }

        _recoveryCodes.Clear();
        _recoveryCodes.AddRange(codes);
    }

    public void DisableMfa()
    {
        TotpSecretProtected = null;
        PendingTotpSecretProtected = null;
        MfaEnabledAt = null;
        _recoveryCodes.Clear();
        RotateSecurityStamp();
    }

    private void RotateSecurityStamp() => SecurityStamp++;
}
