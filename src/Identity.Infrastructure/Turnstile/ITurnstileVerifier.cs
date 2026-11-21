namespace Identity.Infrastructure.Turnstile;

public interface ITurnstileVerifier
{
    Task<TurnstileVerification> VerifyAsync(string token, string? remoteIp, CancellationToken cancellationToken);
}
