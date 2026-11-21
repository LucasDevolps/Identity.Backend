using Identity.Infrastructure.Security;
using Microsoft.IdentityModel.Tokens;
using Identity.UnitTests.Builders;

namespace Identity.UnitTests.Security;

public sealed class SigningKeyStoreTests
{
    [Fact]
    public void Ec_pkcs8_key_signs_with_es256()
    {
        var store = SigningKeyStore.Load(new JwtOptionsBuilder().Build());

        Assert.Equal("key-a", store.ActiveKeyId);
        Assert.Equal([SecurityAlgorithms.EcdsaSha256], store.Algorithms);
        var jwk = Assert.Single(store.PublicJsonWebKeys);
        Assert.Equal("EC", jwk["kty"]);
        Assert.Equal("P-256", jwk["crv"]);
        Assert.False(jwk.ContainsKey("d"));
    }

    [Fact]
    public void Ec_sec1_key_is_supported() =>
        Assert.Equal("ES256", SigningKeyStore.Load(new JwtOptionsBuilder().WithPrivateKey(TestKeys.EcPrivateSec1()).Build()).SigningCredentials.Algorithm);

    [Fact]
    public void Rsa_pkcs1_key_signs_with_rs256()
    {
        var store = SigningKeyStore.Load(new JwtOptionsBuilder().WithPrivateKey(TestKeys.RsaPrivatePkcs1()).Build());

        Assert.Equal([SecurityAlgorithms.RsaSha256], store.Algorithms);
        var jwk = Assert.Single(store.PublicJsonWebKeys);
        Assert.Equal("RSA", jwk["kty"]);
        Assert.True(jwk.ContainsKey("n"));
        Assert.False(jwk.ContainsKey("d"));
    }

    [Fact]
    public void Rsa_pkcs8_key_is_supported() =>
        Assert.Equal("RS256", SigningKeyStore.Load(new JwtOptionsBuilder().WithPrivateKey(TestKeys.RsaPrivatePkcs8()).Build()).SigningCredentials.Algorithm);

    [Fact]
    public void Small_rsa_key_is_rejected() =>
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(new JwtOptionsBuilder().WithPrivateKey(TestKeys.RsaPrivatePkcs1(1024)).Build()));

    [Fact]
    public void P384_key_is_rejected() =>
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(new JwtOptionsBuilder().WithPrivateKey(TestKeys.EcP384Private()).Build()));

    [Fact]
    public void Public_key_cannot_be_the_signing_key() =>
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(new JwtOptionsBuilder().WithPrivateKey(TestKeys.EcPublic()).Build()));

    [Fact]
    public void Non_pem_value_is_rejected() =>
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(new JwtOptionsBuilder().WithPrivateKey("not a key").Build()));

    [Fact]
    public void Missing_key_id_is_rejected()
    {
        var options = new JwtOptionsBuilder().Build();
        options.SigningKey.KeyId = "";
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(options));
    }

    [Fact]
    public void Missing_key_material_is_rejected()
    {
        var options = new JwtOptionsBuilder().Build();
        options.SigningKey.PrivateKeyPem = null;
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(options));
        options.SigningKey.PrivateKeyPath = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(options));
    }

    [Fact]
    public void Key_is_read_from_file_path()
    {
        var path = Path.GetTempFileName();
        File.WriteAllText(path, TestKeys.EcPrivatePkcs8());
        var options = new JwtOptionsBuilder().Build();
        options.SigningKey.PrivateKeyPem = null;
        options.SigningKey.PrivateKeyPath = path;

        Assert.Equal("key-a", SigningKeyStore.Load(options).ActiveKeyId);
        File.Delete(path);
    }

    [Fact]
    public void Additional_public_keys_are_published_for_rotation()
    {
        var store = SigningKeyStore.Load(new JwtOptionsBuilder()
            .WithAdditionalPublicKey("key-old", TestKeys.EcPublic())
            .WithAdditionalPublicKey("key-rsa", TestKeys.RsaPublic())
            .Build());

        Assert.Equal(["key-a", "key-old", "key-rsa"], store.PublicJsonWebKeys.Select(k => k["kid"]));
        Assert.Equal(3, store.ValidationKeys.Count);
        Assert.Equal(["ES256", "RS256"], store.Algorithms);
    }

    [Fact]
    public void Duplicate_key_ids_are_rejected() =>
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(new JwtOptionsBuilder().WithAdditionalPublicKey("key-a", TestKeys.EcPublic()).Build()));

    [Fact]
    public void Additional_key_must_be_public() =>
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(new JwtOptionsBuilder().WithAdditionalPublicKey("key-b", TestKeys.EcPrivatePkcs8()).Build()));

    [Fact]
    public void Small_additional_rsa_key_is_rejected() =>
        Assert.Throws<InvalidOperationException>(() => SigningKeyStore.Load(new JwtOptionsBuilder().WithAdditionalPublicKey("key-b", TestKeys.RsaPublic(1024)).Build()));
}
