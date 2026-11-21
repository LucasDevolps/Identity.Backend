using Identity.Domain;
using Identity.Domain.Auditing;
using Identity.Domain.Mfa;
using Identity.Domain.Recovery;
using Identity.UnitTests.Builders;

namespace Identity.UnitTests.Domain;

public sealed class TokenEntityTests
{
    [Fact]
    public void Reset_token_is_usable_once_before_expiry()
    {
        var user = new UserBuilder().Build();
        var token = PasswordResetToken.Issue(user, Hashes.Random(), PasswordTokenPurpose.Reset, TimeSpan.FromMinutes(15), TestClock.Start);

        Assert.True(token.IsUsableFor(user, TestClock.Start.AddMinutes(14)));
        Assert.False(token.IsUsableFor(user, TestClock.Start.AddMinutes(15)));
        token.Consume(TestClock.Start);
        Assert.False(token.IsUsableFor(user, TestClock.Start));
        Assert.Throws<DomainException>(() => token.Consume(TestClock.Start));
    }

    [Fact]
    public void Reset_token_becomes_obsolete_when_stamp_changes()
    {
        var user = new UserBuilder().Build();
        var token = PasswordResetToken.Issue(user, Hashes.Random(), PasswordTokenPurpose.Activation, TimeSpan.FromHours(1), TestClock.Start);

        user.SetPassword("other", TestClock.Start);

        Assert.False(token.IsUsableFor(user, TestClock.Start));
    }

    [Fact]
    public void Reset_token_rejects_invalid_hash_or_lifetime()
    {
        var user = new UserBuilder().Build();
        Assert.Throws<DomainException>(() => PasswordResetToken.Issue(user, new byte[5], PasswordTokenPurpose.Reset, TimeSpan.FromMinutes(1), TestClock.Start));
        Assert.Throws<DomainException>(() => PasswordResetToken.Issue(user, Hashes.Random(), PasswordTokenPurpose.Reset, TimeSpan.Zero, TestClock.Start));
    }

    [Fact]
    public void Reset_token_is_not_usable_for_disabled_user()
    {
        var user = new UserBuilder().Build();
        var token = PasswordResetToken.Issue(user, Hashes.Random(), PasswordTokenPurpose.Reset, TimeSpan.FromMinutes(15), TestClock.Start);
        user.Disable(TestClock.Start);
        Assert.False(token.IsUsableFor(user, TestClock.Start));
    }

    [Fact]
    public void Mfa_challenge_honors_kind_attempts_and_expiry()
    {
        var user = new UserBuilder().Build();
        var challenge = MfaChallenge.Issue(user, Hashes.Random(), MfaChallengeKind.Verify, TimeSpan.FromMinutes(5), TestClock.Start);

        Assert.True(challenge.IsUsableFor(user, MfaChallengeKind.Verify, 2, TestClock.Start));
        Assert.False(challenge.IsUsableFor(user, MfaChallengeKind.Enroll, 2, TestClock.Start));
        Assert.False(challenge.IsUsableFor(user, MfaChallengeKind.Verify, 2, TestClock.Start.AddMinutes(5)));
        challenge.RegisterFailedAttempt();
        challenge.RegisterFailedAttempt();
        Assert.False(challenge.IsUsableFor(user, MfaChallengeKind.Verify, 2, TestClock.Start));
    }

    [Fact]
    public void Mfa_challenge_is_single_use()
    {
        var user = new UserBuilder().Build();
        var challenge = MfaChallenge.Issue(user, Hashes.Random(), MfaChallengeKind.Enroll, TimeSpan.FromMinutes(5), TestClock.Start);

        challenge.Consume(TestClock.Start);

        Assert.False(challenge.IsUsableFor(user, MfaChallengeKind.Enroll, 5, TestClock.Start));
        Assert.Throws<DomainException>(() => challenge.Consume(TestClock.Start));
        Assert.Throws<DomainException>(() => MfaChallenge.Issue(user, new byte[3], MfaChallengeKind.Enroll, TimeSpan.FromMinutes(5), TestClock.Start));
    }

    [Fact]
    public void Audit_event_truncates_long_values()
    {
        var audit = AuditEvent.Create("login", "failure", TestClock.Start, ipAddress: new string('1', 60), traceId: new string('a', 40), detail: new string('d', 300));

        Assert.Equal(45, audit.IpAddress!.Length);
        Assert.Equal(32, audit.TraceId!.Length);
        Assert.Equal(AuditEvent.DetailMaxLength, audit.Detail!.Length);
        Assert.Throws<ArgumentException>(() => AuditEvent.Create(" ", "x", TestClock.Start));
    }
}
