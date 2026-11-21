using System.Globalization;
using System.Security.Cryptography;
using Identity.Infrastructure.Resources;
using Microsoft.IdentityModel.Tokens;

namespace Identity.Infrastructure.Security;

public sealed class SigningKeyStore
{
    private SigningKeyStore(SigningCredentials credentials, IReadOnlyList<SecurityKey> validationKeys, IReadOnlyList<IReadOnlyDictionary<string, string>> jwks)
    {
        SigningCredentials = credentials;
        ValidationKeys = validationKeys;
        PublicJsonWebKeys = jwks;
        Algorithms = jwks.Select(k => k["alg"]).Distinct(StringComparer.Ordinal).ToList();
    }

    public SigningCredentials SigningCredentials { get; }

    public string ActiveKeyId => SigningCredentials.Key.KeyId;

    public IReadOnlyList<SecurityKey> ValidationKeys { get; }

    public IReadOnlyList<string> Algorithms { get; }

    public IReadOnlyList<IReadOnlyDictionary<string, string>> PublicJsonWebKeys { get; }

    public static SigningKeyStore Load(JwtOptions options, CultureInfo? culture = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        culture ??= CultureInfo.CurrentUICulture;
        var signing = options.SigningKey;
        if (string.IsNullOrWhiteSpace(signing.KeyId))
        {
            throw Error(culture, nameof(InfrastructureMessages.SigningKeyIdRequired));
        }

        var privatePem = ReadPem(signing.PrivateKeyPem, signing.PrivateKeyPath, "Jwt:SigningKey", culture);
        var (signingKey, publicKey, algorithm) = LoadPrivate(privatePem, signing.KeyId, culture);
        var validation = new List<SecurityKey> { publicKey };
        var jwks = new List<IReadOnlyDictionary<string, string>> { ToJwk(publicKey, algorithm) };
        var ids = new HashSet<string>(StringComparer.Ordinal) { signing.KeyId };

        foreach (var additional in options.AdditionalPublicKeys)
        {
            if (string.IsNullOrWhiteSpace(additional.KeyId) || !ids.Add(additional.KeyId))
            {
                throw Error(culture, nameof(InfrastructureMessages.SigningKeyDuplicateId));
            }

            var pem = ReadPem(additional.PublicKeyPem, additional.PublicKeyPath, $"Jwt:AdditionalPublicKeys:{additional.KeyId}", culture);
            var (key, alg) = LoadPublic(pem, additional.KeyId, culture);
            validation.Add(key);
            jwks.Add(ToJwk(key, alg));
        }

        return new SigningKeyStore(new SigningCredentials(signingKey, algorithm), validation, jwks);
    }

    private static string ReadPem(string? inline, string? path, string name, CultureInfo culture)
    {
        if (!string.IsNullOrWhiteSpace(inline))
        {
            return inline;
        }

        if (string.IsNullOrWhiteSpace(path))
        {
            throw Error(culture, nameof(InfrastructureMessages.SigningKeyPemRequired), name);
        }

        if (!File.Exists(path))
        {
            throw Error(culture, nameof(InfrastructureMessages.SigningKeyFileMissing), name);
        }

        return File.ReadAllText(path);
    }

    private static (SecurityKey Signing, SecurityKey Public, string Algorithm) LoadPrivate(string pem, string keyId, CultureInfo culture)
    {
        var label = PemLabel(pem);
        if (label is "RSA PRIVATE KEY" || (label is "PRIVATE KEY" && TryImportRsa(pem, out _)))
        {
            var rsa = RSA.Create();
            rsa.ImportFromPem(pem);
            EnsureRsaSize(rsa, culture);
            var publicRsa = RSA.Create(rsa.ExportParameters(false));
            return (new RsaSecurityKey(rsa) { KeyId = keyId }, new RsaSecurityKey(publicRsa) { KeyId = keyId }, SecurityAlgorithms.RsaSha256);
        }

        if (label is "EC PRIVATE KEY" or "PRIVATE KEY")
        {
            var ecdsa = ECDsa.Create();
            try
            {
                ecdsa.ImportFromPem(pem);
            }
            catch (CryptographicException)
            {
                ecdsa.Dispose();
                throw Error(culture, nameof(InfrastructureMessages.SigningKeyUnsupported));
            }

            EnsureP256(ecdsa, culture);
            var publicEcdsa = ECDsa.Create(ecdsa.ExportParameters(false));
            return (new ECDsaSecurityKey(ecdsa) { KeyId = keyId }, new ECDsaSecurityKey(publicEcdsa) { KeyId = keyId }, SecurityAlgorithms.EcdsaSha256);
        }

        throw Error(culture, nameof(InfrastructureMessages.SigningKeyNotPem));
    }

    private static (SecurityKey Key, string Algorithm) LoadPublic(string pem, string keyId, CultureInfo culture)
    {
        if (PemLabel(pem) is not ("PUBLIC KEY" or "RSA PUBLIC KEY"))
        {
            throw Error(culture, nameof(InfrastructureMessages.AdditionalKeyNotPublic), keyId);
        }

        if (TryImportRsa(pem, out var rsa))
        {
            EnsureRsaSize(rsa!, culture);
            return (new RsaSecurityKey(rsa) { KeyId = keyId }, SecurityAlgorithms.RsaSha256);
        }

        var ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportFromPem(pem);
        }
        catch (CryptographicException)
        {
            ecdsa.Dispose();
            throw Error(culture, nameof(InfrastructureMessages.AdditionalKeyUnsupported), keyId);
        }

        EnsureP256(ecdsa, culture);
        return (new ECDsaSecurityKey(ecdsa) { KeyId = keyId }, SecurityAlgorithms.EcdsaSha256);
    }

    private static bool TryImportRsa(string pem, out RSA? rsa)
    {
        rsa = RSA.Create();
        try
        {
            rsa.ImportFromPem(pem);
            return true;
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException)
        {
            rsa.Dispose();
            rsa = null;
            return false;
        }
    }

    private static string? PemLabel(string pem)
    {
        try
        {
            var fields = PemEncoding.Find(pem);
            return pem[fields.Label].ToString();
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static void EnsureRsaSize(RSA rsa, CultureInfo culture)
    {
        if (rsa.KeySize < 2048)
        {
            throw Error(culture, nameof(InfrastructureMessages.RsaKeyTooSmall));
        }
    }

    private static void EnsureP256(ECDsa ecdsa, CultureInfo culture)
    {
        var curve = ecdsa.ExportParameters(false).Curve;
        if (curve.Oid?.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
        {
            throw Error(culture, nameof(InfrastructureMessages.EcKeyCurve));
        }
    }

    private static InvalidOperationException Error(CultureInfo culture, string name, params object?[] arguments) =>
        new(string.Format(culture, InfrastructureMessages.ResourceManager.GetString(name, culture)!, arguments));

    private static Dictionary<string, string> ToJwk(SecurityKey key, string algorithm)
    {
        var jwk = JsonWebKeyConverter.ConvertFromSecurityKey(key);
        var result = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["kty"] = jwk.Kty,
            ["use"] = "sig",
            ["alg"] = algorithm,
            ["kid"] = key.KeyId,
        };
        if (jwk.Kty == JsonWebAlgorithmsKeyTypes.RSA)
        {
            result["n"] = jwk.N;
            result["e"] = jwk.E;
        }
        else
        {
            result["crv"] = jwk.Crv;
            result["x"] = jwk.X;
            result["y"] = jwk.Y;
        }

        return result;
    }
}
