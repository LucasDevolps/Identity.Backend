using Identity.Domain.Sessions;

namespace Identity.Application.Common;

public sealed class SessionLifetimeOptions
{
    public const string SectionName = "Session";

    public int IdleTimeoutMinutes { get; set; } = 720;

    public int AbsoluteLifetimeMinutes { get; set; } = 10080;

    public int RefreshReuseGraceSeconds { get; set; } = 20;

    public SessionPolicy ToPolicy() => SessionPolicy.Create(
        TimeSpan.FromMinutes(IdleTimeoutMinutes),
        TimeSpan.FromMinutes(AbsoluteLifetimeMinutes),
        TimeSpan.FromSeconds(RefreshReuseGraceSeconds));
}
