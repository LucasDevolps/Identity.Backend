using Identity.Domain;
using Identity.Domain.Users;

namespace Identity.UnitTests.Domain;

public sealed class EmailAddressTests
{
    [Fact]
    public void Valid_address_is_trimmed_and_normalized()
    {
        var email = EmailAddress.Create("  Ana.Souza@Example.com ");

        Assert.Equal("Ana.Souza@Example.com", email.Value);
        Assert.Equal("ANA.SOUZA@EXAMPLE.COM", email.Normalized);
        Assert.Equal("Ana.Souza", email.LocalPart);
        Assert.Equal(email.Value, email.ToString());
    }

    [Fact]
    public void Address_without_at_sign_is_rejected() => Assert.False(EmailAddress.TryCreate("ana.example.com", out _));

    [Fact]
    public void Address_with_two_at_signs_is_rejected() => Assert.False(EmailAddress.TryCreate("ana@@example.com", out _));

    [Fact]
    public void Address_without_domain_dot_is_rejected() => Assert.False(EmailAddress.TryCreate("ana@localhost", out _));

    [Fact]
    public void Address_with_consecutive_dots_in_domain_is_rejected() => Assert.False(EmailAddress.TryCreate("ana@example..com", out _));

    [Fact]
    public void Address_with_inner_whitespace_is_rejected() => Assert.False(EmailAddress.TryCreate("ana souza@example.com", out _));

    [Fact]
    public void Address_longer_than_limit_is_rejected() => Assert.False(EmailAddress.TryCreate(new string('a', 250) + "@x.com", out _));

    [Fact]
    public void Empty_address_is_rejected() => Assert.False(EmailAddress.TryCreate(" ", out _));

    [Fact]
    public void Create_throws_domain_exception_for_invalid_address()
    {
        var exception = Assert.Throws<DomainException>(() => EmailAddress.Create("invalid"));
        Assert.Equal("invalid_email", exception.Code);
    }

    [Fact]
    public void Normalize_uppercases_and_trims() => Assert.Equal("A@B.CO", EmailAddress.Normalize(" a@b.co "));
}

public sealed class UserTests
{
    private static readonly LockoutPolicy Lockout = LockoutPolicy.Create(3, TimeSpan.FromMinutes(15), TimeSpan.FromMinutes(10));

    [Fact]
    public void New_user_is_active_without_mfa()
    {
        var user = new UserBuilder().WithoutPassword().Build();

        Assert.True(user.IsActive);
        Assert.False(user.HasPassword);
        Assert.False(user.MfaEnabled);
        Assert.Equal(1, user.SecurityStamp);
        Assert.Equal(0, user.RemainingRecoveryCodes);
    }

    [Fact]
    public void Display_name_is_required()
    {
        var exception = Assert.Throws<DomainException>(() => new UserBuilder().WithDisplayName("   ").Build());
        Assert.Equal("invalid_display_name", exception.Code);
    }

    [Fact]
    public void Display_name_longer_than_limit_is_rejected() =>
        Assert.Throws<DomainException>(() => new UserBuilder().WithDisplayName(new string('x', User.DisplayNameMaxLength + 1)).Build());

    [Fact]
    public void Setting_password_rotates_security_stamp_and_clears_lockout()
    {
        var user = new UserBuilder().WithoutPassword().Build();
        user.RecordFailedLogin(Lockout, TestClock.Start);

        user.SetPassword("new-hash", TestClock.Start);

        Assert.Equal("new-hash", user.PasswordHash);
        Assert.Equal(2, user.SecurityStamp);
        Assert.Equal(0, user.FailedLoginCount);
        Assert.Equal(TestClock.Start, user.PasswordChangedAt);
    }

    [Fact]
    public void Upgrading_hash_keeps_security_stamp()
    {
        var user = new UserBuilder().Build();
        var stamp = user.SecurityStamp;

        user.UpgradePasswordHash("rehashed");

        Assert.Equal("rehashed", user.PasswordHash);
        Assert.Equal(stamp, user.SecurityStamp);
    }

    [Fact]
    public void Account_locks_when_failures_reach_the_limit()
    {
        var user = new UserBuilder().Build();

        Assert.False(user.RecordFailedLogin(Lockout, TestClock.Start));
        Assert.False(user.RecordFailedLogin(Lockout, TestClock.Start.AddMinutes(1)));
        Assert.True(user.RecordFailedLogin(Lockout, TestClock.Start.AddMinutes(2)));

        Assert.True(user.IsLockedOut(TestClock.Start.AddMinutes(3)));
        Assert.Equal(TestClock.Start.AddMinutes(12), user.LockoutEndsAt);
    }

    [Fact]
    public void Failures_during_lockout_do_not_extend_it()
    {
        var user = new UserBuilder().Build();
        for (var i = 0; i < 3; i++)
        {
            user.RecordFailedLogin(Lockout, TestClock.Start);
        }

        Assert.False(user.RecordFailedLogin(Lockout, TestClock.Start.AddMinutes(5)));
        Assert.Equal(TestClock.Start.AddMinutes(10), user.LockoutEndsAt);
        Assert.Equal(3, user.FailedLoginCount);
    }

    [Fact]
    public void Lockout_expires_and_next_failure_starts_a_new_count()
    {
        var user = new UserBuilder().Build();
        for (var i = 0; i < 3; i++)
        {
            user.RecordFailedLogin(Lockout, TestClock.Start);
        }

        var afterLockout = TestClock.Start.AddMinutes(11);
        Assert.False(user.IsLockedOut(afterLockout));
        Assert.False(user.RecordFailedLogin(Lockout, afterLockout));
        Assert.Equal(1, user.FailedLoginCount);
        Assert.Null(user.LockoutEndsAt);
    }

    [Fact]
    public void Failures_outside_the_window_restart_the_count()
    {
        var user = new UserBuilder().Build();
        user.RecordFailedLogin(Lockout, TestClock.Start);
        user.RecordFailedLogin(Lockout, TestClock.Start.AddMinutes(1));

        user.RecordFailedLogin(Lockout, TestClock.Start.AddMinutes(30));

        Assert.Equal(1, user.FailedLoginCount);
    }

    [Fact]
    public void Successful_login_resets_counters_and_marks_sign_in()
    {
        var user = new UserBuilder().Build();
        user.RecordFailedLogin(Lockout, TestClock.Start);

        user.ResetFailedLogins();
        user.MarkSignedIn(TestClock.Start.AddMinutes(1));

        Assert.Equal(0, user.FailedLoginCount);
        Assert.Null(user.LastFailedLoginAt);
        Assert.Equal(TestClock.Start.AddMinutes(1), user.LastLoginAt);
    }

    [Fact]
    public void Disabling_rotates_stamp_once_and_enabling_restores()
    {
        var user = new UserBuilder().Build();
        var stamp = user.SecurityStamp;

        user.Disable(TestClock.Start);
        user.Disable(TestClock.Start);
        Assert.False(user.IsActive);
        Assert.Equal(stamp + 1, user.SecurityStamp);
        Assert.Equal(TestClock.Start, user.DisabledAt);

        user.Enable();
        user.Enable();
        Assert.True(user.IsActive);
        Assert.Null(user.DisabledAt);
        Assert.Equal(stamp + 2, user.SecurityStamp);
    }

    [Fact]
    public void Revoking_all_sessions_rotates_stamp()
    {
        var user = new UserBuilder().Build();
        var stamp = user.SecurityStamp;

        user.RevokeAllSessions();

        Assert.Equal(stamp + 1, user.SecurityStamp);
    }

    [Fact]
    public void Totp_enrollment_moves_pending_secret_and_stores_codes()
    {
        var user = new UserBuilder().Build();
        user.StartTotpEnrollment("protected-secret");
        var codes = new[] { RecoveryCode.Create(user.Id, new byte[16], new byte[32], TestClock.Start) };

        user.ConfirmTotpEnrollment(100, codes, TestClock.Start);

        Assert.True(user.MfaEnabled);
        Assert.Null(user.PendingTotpSecretProtected);
        Assert.Equal("protected-secret", user.TotpSecretProtected);
        Assert.Equal(100, user.LastTotpTimeStep);
        Assert.Equal(1, user.RemainingRecoveryCodes);
    }

    [Fact]
    public void Confirming_without_pending_enrollment_fails()
    {
        var user = new UserBuilder().Build();
        var exception = Assert.Throws<DomainException>(() => user.ConfirmTotpEnrollment(1, [], TestClock.Start));
        Assert.Equal("mfa_enrollment_not_started", exception.Code);
    }

    [Fact]
    public void Starting_enrollment_when_mfa_is_enabled_fails()
    {
        var user = EnrolledUser();
        Assert.Throws<DomainException>(() => user.StartTotpEnrollment("other"));
    }

    [Fact]
    public void Totp_time_step_cannot_be_reused()
    {
        var user = EnrolledUser();

        Assert.False(user.TryAcceptTotpTimeStep(100));
        Assert.True(user.TryAcceptTotpTimeStep(101));
        Assert.False(user.TryAcceptTotpTimeStep(101));
    }

    [Fact]
    public void Recovery_code_is_redeemed_only_once()
    {
        var user = EnrolledUser();

        Assert.True(user.TryRedeemRecoveryCode(_ => true, TestClock.Start));
        Assert.False(user.TryRedeemRecoveryCode(_ => true, TestClock.Start));
        Assert.Equal(0, user.RemainingRecoveryCodes);
    }

    [Fact]
    public void Recovery_codes_of_another_user_are_rejected()
    {
        var user = EnrolledUser();
        var foreign = RecoveryCode.Create(Guid.NewGuid(), new byte[16], new byte[32], TestClock.Start);

        Assert.Throws<DomainException>(() => user.ReplaceRecoveryCodes([foreign]));
        Assert.Throws<DomainException>(() => user.ReplaceRecoveryCodes([]));
    }

    [Fact]
    public void Disabling_mfa_clears_secrets_and_rotates_stamp()
    {
        var user = EnrolledUser();
        var stamp = user.SecurityStamp;

        user.DisableMfa();

        Assert.False(user.MfaEnabled);
        Assert.Null(user.TotpSecretProtected);
        Assert.Equal(0, user.RemainingRecoveryCodes);
        Assert.Equal(stamp + 1, user.SecurityStamp);
    }

    [Fact]
    public void Recovery_code_requires_salt_and_sha256_hash() =>
        Assert.Throws<DomainException>(() => RecoveryCode.Create(Guid.NewGuid(), new byte[8], new byte[32], TestClock.Start));

    [Fact]
    public void Lockout_policy_rejects_invalid_values()
    {
        Assert.Throws<DomainException>(() => LockoutPolicy.Create(0, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1)));
        Assert.Throws<DomainException>(() => LockoutPolicy.Create(1, TimeSpan.Zero, TimeSpan.FromMinutes(1)));
    }

    private static User EnrolledUser()
    {
        var user = new UserBuilder().Build();
        user.StartTotpEnrollment("protected-secret");
        user.ConfirmTotpEnrollment(100, [RecoveryCode.Create(user.Id, new byte[16], new byte[32], TestClock.Start)], TestClock.Start);
        return user;
    }
}
