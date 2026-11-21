using Identity.Domain;
using Identity.Domain.Auditing;
using Identity.Domain.Mfa;
using Identity.Domain.Recovery;
using Identity.Domain.Sessions;

namespace Identity.UnitTests.Domain;

public sealed class SessionTests
{
    private static readonly SessionPolicy Policy = new SessionPolicyBuilder().Build();

    [Fact]
    public void Start_creates_first_generation_token()
    {
        var user = new UserBuilder().Build();

        var (session, token) = Session.Start(user, Hashes.Random(), ["pwd", "pwd"], "Mozilla/5.0", Policy, TestClock.Start);

        Assert.Equal(1, session.CurrentGeneration);
        Assert.Equal(1, token.Generation);
        Assert.Equal(session.Id, token.SessionId);
        Assert.Equal(user.SecurityStamp, session.SecurityStamp);
        Assert.Equal(["pwd"], session.AuthenticationMethodList);
        Assert.Equal("Mozilla/5.0", session.UserAgent);
        Assert.True(session.IsValidFor(user, TestClock.Start));
        Assert.Equal(TestClock.Start.AddHours(12), session.RefreshTokenExpiresAt);
    }

    [Fact]
    public void Start_rejects_inactive_users()
    {
        var user = new UserBuilder().Disabled().Build();
        Assert.Throws<DomainException>(() => Session.Start(user, Hashes.Random(), ["pwd"], null, Policy, TestClock.Start));
    }

    [Fact]
    public void Start_requires_an_authentication_method()
    {
        var user = new UserBuilder().Build();
        Assert.Throws<DomainException>(() => Session.Start(user, Hashes.Random(), [], null, Policy, TestClock.Start));
    }

    [Fact]
    public void Refresh_token_must_be_a_sha256_hash()
    {
        var user = new UserBuilder().Build();
        Assert.Throws<DomainException>(() => Session.Start(user, new byte[10], ["pwd"], null, Policy, TestClock.Start));
    }

    [Fact]
    public void User_agent_is_sanitized_and_truncated()
    {
        var user = new UserBuilder().Build();
        var (session, _) = Session.Start(user, Hashes.Random(), ["pwd"], "agent\r\n" + new string('x', 400), Policy, TestClock.Start);

        Assert.Equal(Session.UserAgentMaxLength, session.UserAgent!.Length);
        Assert.DoesNotContain('\n', session.UserAgent);
    }

    [Fact]
    public void Blank_user_agent_is_stored_as_null()
    {
        var user = new UserBuilder().Build();
        var (session, _) = Session.Start(user, Hashes.Random(), ["pwd"], "  ", Policy, TestClock.Start);
        Assert.Null(session.UserAgent);
    }

    [Fact]
    public void Refresh_rotates_and_marks_presented_token_consumed()
    {
        var user = new UserBuilder().Build();
        var (session, token) = Session.Start(user, Hashes.Random(), ["pwd"], null, Policy, TestClock.Start);
        var now = TestClock.Start.AddMinutes(5);

        var result = session.Refresh(token, Hashes.Random(), user, Policy, now);

        Assert.Equal(RefreshOutcome.Rotated, result.Outcome);
        Assert.Equal(2, result.Token!.Generation);
        Assert.Equal(2, session.CurrentGeneration);
        Assert.Equal(now, token.ConsumedAt);
        Assert.Equal(now, session.LastRefreshedAt);
    }

    [Fact]
    public void Previous_token_within_grace_gets_a_sibling_without_advancing_generation()
    {
        var user = new UserBuilder().Build();
        var (session, token) = Session.Start(user, Hashes.Random(), ["pwd"], null, Policy, TestClock.Start);
        session.Refresh(token, Hashes.Random(), user, Policy, TestClock.Start);

        var retry = session.Refresh(token, Hashes.Random(), user, Policy, TestClock.Start.AddSeconds(10));

        Assert.Equal(RefreshOutcome.ReissuedWithinGrace, retry.Outcome);
        Assert.Equal(2, retry.Token!.Generation);
        Assert.Equal(2, session.CurrentGeneration);
        Assert.Null(session.RevokedAt);
    }

    [Fact]
    public void Previous_token_after_grace_revokes_the_session()
    {
        var user = new UserBuilder().Build();
        var (session, token) = Session.Start(user, Hashes.Random(), ["pwd"], null, Policy, TestClock.Start);
        var successor = session.Refresh(token, Hashes.Random(), user, Policy, TestClock.Start).Token!;

        var reuse = session.Refresh(token, Hashes.Random(), user, Policy, TestClock.Start.AddSeconds(21));

        Assert.Equal(RefreshOutcome.ReuseDetected, reuse.Outcome);
        Assert.False(reuse.Succeeded);
        Assert.Equal(RevocationReasons.RefreshTokenReuse, session.RevocationReason);
        Assert.Equal(RefreshOutcome.SessionInactive, session.Refresh(successor, Hashes.Random(), user, Policy, TestClock.Start.AddSeconds(22)).Outcome);
    }

    [Fact]
    public void Token_two_generations_old_is_reuse_even_inside_grace()
    {
        var user = new UserBuilder().Build();
        var (session, first) = Session.Start(user, Hashes.Random(), ["pwd"], null, Policy, TestClock.Start);
        var second = session.Refresh(first, Hashes.Random(), user, Policy, TestClock.Start).Token!;
        session.Refresh(second, Hashes.Random(), user, Policy, TestClock.Start.AddSeconds(1));

        var reuse = session.Refresh(first, Hashes.Random(), user, Policy, TestClock.Start.AddSeconds(2));

        Assert.Equal(RefreshOutcome.ReuseDetected, reuse.Outcome);
    }

    [Fact]
    public void Zero_grace_turns_every_retry_into_reuse()
    {
        var policy = new SessionPolicyBuilder().WithGrace(TimeSpan.Zero).Build();
        var user = new UserBuilder().Build();
        var (session, token) = Session.Start(user, Hashes.Random(), ["pwd"], null, policy, TestClock.Start);
        session.Refresh(token, Hashes.Random(), user, policy, TestClock.Start);

        Assert.Equal(RefreshOutcome.ReuseDetected, session.Refresh(token, Hashes.Random(), user, policy, TestClock.Start.AddSeconds(1)).Outcome);
    }

    [Fact]
    public void Idle_timeout_ends_the_session()
    {
        var policy = new SessionPolicyBuilder().WithIdleTimeout(TimeSpan.FromMinutes(30)).Build();
        var user = new UserBuilder().Build();
        var (session, token) = Session.Start(user, Hashes.Random(), ["pwd"], null, policy, TestClock.Start);

        var result = session.Refresh(token, Hashes.Random(), user, policy, TestClock.Start.AddMinutes(31));

        Assert.Equal(RefreshOutcome.SessionInactive, result.Outcome);
        Assert.False(session.IsActive(TestClock.Start.AddMinutes(31)));
    }

    [Fact]
    public void Absolute_lifetime_ends_the_session_even_with_activity()
    {
        var policy = new SessionPolicyBuilder().WithIdleTimeout(TimeSpan.FromMinutes(30)).WithAbsoluteLifetime(TimeSpan.FromMinutes(50)).Build();
        var user = new UserBuilder().Build();
        var (session, token) = Session.Start(user, Hashes.Random(), ["pwd"], null, policy, TestClock.Start);
        var next = session.Refresh(token, Hashes.Random(), user, policy, TestClock.Start.AddMinutes(25)).Token!;

        Assert.Equal(TestClock.Start.AddMinutes(50), session.RefreshTokenExpiresAt);
        Assert.Equal(RefreshOutcome.SessionInactive, session.Refresh(next, Hashes.Random(), user, policy, TestClock.Start.AddMinutes(51)).Outcome);
    }

    [Fact]
    public void Security_stamp_change_revokes_on_refresh()
    {
        var user = new UserBuilder().Build();
        var (session, token) = Session.Start(user, Hashes.Random(), ["pwd"], null, Policy, TestClock.Start);
        user.RevokeAllSessions();

        var result = session.Refresh(token, Hashes.Random(), user, Policy, TestClock.Start);

        Assert.Equal(RefreshOutcome.SessionInactive, result.Outcome);
        Assert.Equal(RevocationReasons.SecurityStampChanged, session.RevocationReason);
        Assert.False(session.IsValidFor(user, TestClock.Start));
    }

    [Fact]
    public void Disabled_user_revokes_on_refresh()
    {
        var user = new UserBuilder().Build();
        var (session, token) = Session.Start(user, Hashes.Random(), ["pwd"], null, Policy, TestClock.Start);
        user.Disable(TestClock.Start);

        session.Refresh(token, Hashes.Random(), user, Policy, TestClock.Start);

        Assert.Equal(RevocationReasons.UserDisabled, session.RevocationReason);
    }

    [Fact]
    public void Token_of_another_session_is_rejected()
    {
        var user = new UserBuilder().Build();
        var (session, _) = Session.Start(user, Hashes.Random(), ["pwd"], null, Policy, TestClock.Start);
        var (_, foreign) = Session.Start(user, Hashes.Random(), ["pwd"], null, Policy, TestClock.Start);

        Assert.Throws<DomainException>(() => session.Refresh(foreign, Hashes.Random(), user, Policy, TestClock.Start));
    }

    [Fact]
    public void Revoke_is_idempotent_and_keeps_first_reason()
    {
        var user = new UserBuilder().Build();
        var (session, _) = Session.Start(user, Hashes.Random(), ["pwd"], null, Policy, TestClock.Start);

        Assert.True(session.Revoke(RevocationReasons.Logout, TestClock.Start));
        Assert.False(session.Revoke(RevocationReasons.LogoutAll, TestClock.Start.AddMinutes(1)));
        Assert.Equal(RevocationReasons.Logout, session.RevocationReason);
    }

    [Fact]
    public void Policy_rejects_inconsistent_values()
    {
        Assert.Throws<DomainException>(() => SessionPolicy.Create(TimeSpan.Zero, TimeSpan.FromHours(1), TimeSpan.Zero));
        Assert.Throws<DomainException>(() => SessionPolicy.Create(TimeSpan.FromHours(2), TimeSpan.FromHours(1), TimeSpan.Zero));
        Assert.Throws<DomainException>(() => SessionPolicy.Create(TimeSpan.FromHours(1), TimeSpan.FromHours(1), TimeSpan.FromMinutes(3)));
    }
}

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
