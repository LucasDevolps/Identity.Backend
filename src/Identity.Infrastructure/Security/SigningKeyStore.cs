using System.Security.Cryptography;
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

    public static SigningKeyStore Load(JwtOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var signing = options.SigningKey;
        if (string.IsNullOrWhiteSpace(signing.KeyId))
        {
            throw new InvalidOperationException("Jwt:SigningKey:KeyId is required.");
        }

        var privatePem = ReadPem(signing.PrivateKeyPem, signing.PrivateKeyPath, "Jwt:SigningKey");
        var (signingKey, publicKey, algorithm) = LoadPrivate(privatePem, signing.KeyId);
        var validation = new List<SecurityKey> { publicKey };
        var jwks = new List<IReadOnlyDictionary<string, string>> { ToJwk(publicKey, algorithm) };
        var ids = new HashSet<string>(StringComparer.Ordinal) { signing.KeyId };

        foreach (var additional in options.AdditionalPublicKeys)
        {
            if (string.IsNullOrWhiteSpace(additional.KeyId) || !ids.Add(additional.KeyId))
            {
                throw new InvalidOperationException("Every Jwt:AdditionalPublicKeys entry needs a unique KeyId.");
            }

            var pem = ReadPem(additional.PublicKeyPem, additional.PublicKeyPath, $"Jwt:AdditionalPublicKeys:{additional.KeyId}");
            var (key, alg) = LoadPublic(pem, additional.KeyId);
            validation.Add(key);
            jwks.Add(ToJwk(key, alg));
        }

        return new SigningKeyStore(new SigningCredentials(signingKey, algorithm), validation, jwks);
    }

    private static string ReadPem(string? inline, string? path, string name)
    {
        if (!string.IsNullOrWhiteSpace(inline))
        {
            return inline;
        }

        if (string.IsNullOrWhiteSpace(path))
        {
            throw new InvalidOperationException($"{name} needs a PEM file path or an inline PEM value.");
        }

        if (!File.Exists(path))
        {
            throw new InvalidOperationException($"{name}: the configured key file does not exist.");
        }

        return File.ReadAllText(path);
    }

    private static (SecurityKey Signing, SecurityKey Public, string Algorithm) LoadPrivate(string pem, string keyId)
    {
        var label = PemLabel(pem);
        if (label is "RSA PRIVATE KEY" || (label is "PRIVATE KEY" && TryImportRsa(pem, out _)))
        {
            var rsa = RSA.Create();
            rsa.ImportFromPem(pem);
            EnsureRsaSize(rsa);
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
                throw new InvalidOperationException("Jwt:SigningKey is not a supported RSA or EC private key.");
            }

            EnsureP256(ecdsa);
            var publicEcdsa = ECDsa.Create(ecdsa.ExportParameters(false));
            return (new ECDsaSecurityKey(ecdsa) { KeyId = keyId }, new ECDsaSecurityKey(publicEcdsa) { KeyId = keyId }, SecurityAlgorithms.EcdsaSha256);
        }

        throw new InvalidOperationException("Jwt:SigningKey must be a PEM encoded private key.");
    }

    private static (SecurityKey Key, string Algorithm) LoadPublic(string pem, string keyId)
    {
        if (PemLabel(pem) is not ("PUBLIC KEY" or "RSA PUBLIC KEY"))
        {
            throw new InvalidOperationException($"The additional key {keyId} must be a PEM encoded public key.");
        }

        if (TryImportRsa(pem, out var rsa))
        {
            EnsureRsaSize(rsa!);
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
            throw new InvalidOperationException($"The additional key {keyId} is not a supported RSA or EC public key.");
        }

        EnsureP256(ecdsa);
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

    private static void EnsureRsaSize(RSA rsa)
    {
        if (rsa.KeySize < 2048)
        {
            throw new InvalidOperationException("RSA signing keys must have at least 2048 bits.");
        }
    }

    private static void EnsureP256(ECDsa ecdsa)
    {
        var curve = ecdsa.ExportParameters(false).Curve;
        if (curve.Oid?.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
        {
            throw new InvalidOperationException("EC signing keys must use the P-256 curve (ES256).");
        }
    }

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
