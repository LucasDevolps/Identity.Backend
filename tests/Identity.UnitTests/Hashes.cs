namespace Identity.UnitTests;

public static class Hashes
{
    public static byte[] Random() => System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
}
