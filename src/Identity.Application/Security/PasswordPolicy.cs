using Identity.Application.Common;
using Identity.Domain.Users;
using Microsoft.Extensions.Options;

namespace Identity.Application.Security;

public sealed class PasswordPolicy(IOptions<PasswordPolicyOptions> options)
{
    public const string Required = "password_required";
    public const string TooShort = "password_too_short";
    public const string TooLong = "password_too_long";
    public const string TooSimple = "password_too_simple";
    public const string Common = "password_common";
    public const string ContainsEmail = "password_contains_email";
    public const string Unchanged = "password_unchanged";

    private static readonly HashSet<string> CommonPasswords = new(StringComparer.OrdinalIgnoreCase)
    {
        "password1234", "password12345", "password123456", "passwordpassword", "123456789012", "1234567890123",
        "12345678901234", "123456789abc", "qwertyuiop12", "qwertyuiop123", "qwerty123456", "qwertyqwerty",
        "1q2w3e4r5t6y", "1qaz2wsx3edc", "iloveyou1234", "administrator", "administrator1", "changeme1234",
        "letmein12345", "welcome12345", "welcome123456", "abcdefghijkl", "abc123abc123", "senha1234567",
        "senhasenha123", "mudar1234567", "trocar123456", "brasil123456", "admin1234567", "aaaaaaaaaaaa",
        "monkey123456", "dragon123456", "football1234", "baseball1234", "sunshine1234", "princess1234",
        "superman1234", "trustno1trustno1", "passw0rdpassw0rd", "p@ssw0rd1234",
    };

    public IReadOnlyList<string> Validate(string? password, EmailAddress? email)
    {
        if (string.IsNullOrEmpty(password))
        {
            return [Required];
        }

        var settings = options.Value;
        var errors = new List<string>();
        var length = password.EnumerateRunes().Count();
        if (length < settings.MinLength)
        {
            errors.Add(TooShort);
        }

        if (length > settings.MaxLength)
        {
            errors.Add(TooLong);
        }

        if (password.Distinct().Count() < 4)
        {
            errors.Add(TooSimple);
        }

        if (CommonPasswords.Contains(password))
        {
            errors.Add(Common);
        }

        if (email is not null && email.LocalPart.Length >= 3 && password.Contains(email.LocalPart, StringComparison.OrdinalIgnoreCase))
        {
            errors.Add(ContainsEmail);
        }

        return errors;
    }
}
