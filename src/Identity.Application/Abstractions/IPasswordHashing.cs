namespace Identity.Application.Abstractions;

public interface IPasswordHashing
{
    string Hash(string password);

    PasswordCheck Verify(string passwordHash, string password);

    void VerifyAgainstDummy(string password);
}
