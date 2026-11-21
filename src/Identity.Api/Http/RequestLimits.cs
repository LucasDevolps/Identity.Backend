namespace Identity.Api.Http;

public static class RequestLimits
{
    public const int MaxEmailLength = 254;
    public const int MaxSecretLength = 1024;
    public const int MaxCodeLength = 64;

    public static bool IsPresent(string? value, int maxLength) => !string.IsNullOrEmpty(value) && value.Length <= maxLength;
}
