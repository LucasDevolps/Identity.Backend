namespace Identity.Api.Http;

public static class RequestLimits
{
    public const int MaxEmailLength = 254;
    public const int MaxSecretLength = 1024;
    public const int MaxCodeLength = 64;
    public const int MaxDisplayNameLength = 100;
    public const int MaxTurnstileTokenLength = 2048;
}
