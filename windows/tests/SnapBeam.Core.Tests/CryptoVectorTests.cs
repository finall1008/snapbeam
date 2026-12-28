using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SnapBeam.Core.Crypto;
using SnapBeam.Core.Models;
using Xunit;

namespace SnapBeam.Core.Tests;

public sealed class CryptoVectorTests
{
    private sealed class VectorFile
    {
        [JsonPropertyName("vault_id")] public string VaultId { get; set; } = "";
        [JsonPropertyName("alice")] public DeviceVec Alice { get; set; } = new();
        [JsonPropertyName("bob")] public DeviceVec Bob { get; set; } = new();
        [JsonPropertyName("auth")] public AuthVec Auth { get; set; } = new();
        [JsonPropertyName("device_cert")] public DeviceCertVec DeviceCert { get; set; } = new();
        [JsonPropertyName("key_wrap")] public KeyWrapVec KeyWrap { get; set; } = new();
        [JsonPropertyName("item_encryption")] public ItemEncryptionVec ItemEncryption { get; set; } = new();
        [JsonPropertyName("revoke")] public RevokeVec Revoke { get; set; } = new();
        [JsonPropertyName("sas")] public SasVec Sas { get; set; } = new();
    }

    private sealed class DeviceVec
    {
        [JsonPropertyName("device_id")] public string DeviceId { get; set; } = "";
        [JsonPropertyName("platform")] public string Platform { get; set; } = "";
        [JsonPropertyName("name")] public string Name { get; set; } = "";
        [JsonPropertyName("sign_priv_b64")] public string SignPrivB64 { get; set; } = "";
        [JsonPropertyName("sign_pub_b64")] public string SignPubB64 { get; set; } = "";
        [JsonPropertyName("kx_priv_b64")] public string KxPrivB64 { get; set; } = "";
        [JsonPropertyName("kx_pub_b64")] public string KxPubB64 { get; set; } = "";

        public DeviceIdentity ToIdentity() => new()
        {
            DeviceId = DeviceId,
            Name = Name,
            Platform = Platform,
            SignPrivB64 = SignPrivB64,
            SignPubB64 = SignPubB64,
            KxPrivB64 = KxPrivB64,
            KxPubB64 = KxPubB64,
        };
    }

    private sealed class AuthVec
    {
        [JsonPropertyName("body_b64")] public string BodyB64 { get; set; } = "";
        [JsonPropertyName("body_sha256_hex")] public string BodySha256Hex { get; set; } = "";
        [JsonPropertyName("canonical")] public string Canonical { get; set; } = "";
        [JsonPropertyName("method")] public string Method { get; set; } = "";
        [JsonPropertyName("nonce")] public string Nonce { get; set; } = "";
        [JsonPropertyName("path")] public string Path { get; set; } = "";
        [JsonPropertyName("signature_b64")] public string SignatureB64 { get; set; } = "";
        [JsonPropertyName("timestamp_ms")] public long TimestampMs { get; set; }
    }

    private sealed class DeviceCertVec
    {
        [JsonPropertyName("canonical")] public string Canonical { get; set; } = "";
        [JsonPropertyName("device_id")] public string DeviceId { get; set; } = "";
        [JsonPropertyName("issued_at")] public long IssuedAt { get; set; }
        [JsonPropertyName("issuer_device_id")] public string IssuerDeviceId { get; set; } = "";
        [JsonPropertyName("platform")] public string Platform { get; set; } = "";
        [JsonPropertyName("signature_b64")] public string SignatureB64 { get; set; } = "";
        [JsonPropertyName("vault_id")] public string VaultId { get; set; } = "";
    }

    private sealed class KeyWrapVec
    {
        [JsonPropertyName("aad")] public string Aad { get; set; } = "";
        [JsonPropertyName("ciphertext_b64")] public string CiphertextB64 { get; set; } = "";
        [JsonPropertyName("eph_priv_b64")] public string EphPrivB64 { get; set; } = "";
        [JsonPropertyName("eph_pub_b64")] public string EphPubB64 { get; set; } = "";
        [JsonPropertyName("epoch")] public int Epoch { get; set; }
        [JsonPropertyName("epoch_key_b64")] public string EpochKeyB64 { get; set; } = "";
        [JsonPropertyName("nonce_b64")] public string NonceB64 { get; set; } = "";
        [JsonPropertyName("sender_device_id")] public string SenderDeviceId { get; set; } = "";
        [JsonPropertyName("shared_secret_b64")] public string SharedSecretB64 { get; set; } = "";
        [JsonPropertyName("sig_canonical")] public string SigCanonical { get; set; } = "";
        [JsonPropertyName("signature_b64")] public string SignatureB64 { get; set; } = "";
        [JsonPropertyName("target_device_id")] public string TargetDeviceId { get; set; } = "";
        [JsonPropertyName("wrap_key_b64")] public string WrapKeyB64 { get; set; } = "";
    }

    private sealed class ItemEncryptionVec
    {
        [JsonPropertyName("aad")] public string Aad { get; set; } = "";
        [JsonPropertyName("blob_id")] public string BlobId { get; set; } = "";
        [JsonPropertyName("burn_after_read")] public bool BurnAfterRead { get; set; }
        [JsonPropertyName("ciphertext_b64")] public string CiphertextB64 { get; set; } = "";
        [JsonPropertyName("ciphertext_sha256_hex")] public string CiphertextSha256Hex { get; set; } = "";
        [JsonPropertyName("epoch")] public int Epoch { get; set; }
        [JsonPropertyName("expires_at")] public long ExpiresAt { get; set; }
        [JsonPropertyName("item_id")] public string ItemId { get; set; } = "";
        [JsonPropertyName("item_key_b64")] public string ItemKeyB64 { get; set; } = "";
        [JsonPropertyName("kind")] public string Kind { get; set; } = "";
        [JsonPropertyName("meta_json")] public string MetaJson { get; set; } = "";
        [JsonPropertyName("nonce_b64")] public string NonceB64 { get; set; } = "";
        [JsonPropertyName("plaintext_frame_b64")] public string PlaintextFrameB64 { get; set; } = "";
        [JsonPropertyName("raw_content_b64")] public string RawContentB64 { get; set; } = "";
        [JsonPropertyName("sender_device_id")] public string SenderDeviceId { get; set; } = "";
        [JsonPropertyName("sig_canonical")] public string SigCanonical { get; set; } = "";
        [JsonPropertyName("signature_b64")] public string SignatureB64 { get; set; } = "";
    }

    private sealed class RevokeVec
    {
        [JsonPropertyName("canonical")] public string Canonical { get; set; } = "";
        [JsonPropertyName("issued_at")] public long IssuedAt { get; set; }
        [JsonPropertyName("issuer_device_id")] public string IssuerDeviceId { get; set; } = "";
        [JsonPropertyName("new_epoch")] public int NewEpoch { get; set; }
        [JsonPropertyName("signature_b64")] public string SignatureB64 { get; set; } = "";
        [JsonPropertyName("target_device_id")] public string TargetDeviceId { get; set; } = "";
    }

    private sealed class SasVec
    {
        [JsonPropertyName("input")] public string Input { get; set; } = "";
        [JsonPropertyName("sas_code")] public string SasCode { get; set; } = "";
    }

    private static VectorFile LoadVectors()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "docs", "crypto_test_vectors.json");
            if (File.Exists(candidate))
            {
                var json = File.ReadAllText(candidate, Encoding.UTF8);
                return JsonSerializer.Deserialize<VectorFile>(json)
                    ?? throw new InvalidDataException("Failed to deserialize crypto_test_vectors.json");
            }
            dir = dir.Parent;
        }
        throw new FileNotFoundException("Could not locate docs/crypto_test_vectors.json from test base directory.");
    }

    [Fact]
    public void AliceAndBobKeyDerivation_MatchesGoldenVectors()
    {
        var vec = LoadVectors();
        foreach (var dev in new[] { vec.Alice, vec.Bob })
        {
            var signPriv = SnapBeamCrypto.DecodeBase64(dev.SignPrivB64, "sign_priv", 32);
            var signPub = SnapBeamCrypto.DeriveEd25519PublicKey(signPriv);
            Assert.Equal(dev.SignPubB64, Convert.ToBase64String(signPub));

            var kxPriv = SnapBeamCrypto.DecodeBase64(dev.KxPrivB64, "kx_priv", 32);
            var kxPub = SnapBeamCrypto.DeriveX25519PublicKey(kxPriv);
            Assert.Equal(dev.KxPubB64, Convert.ToBase64String(kxPub));
        }
    }

    [Fact]
    public void AuthVector_MatchesByteForByte()
    {
        var vec = LoadVectors();
        var body = SnapBeamCrypto.DecodeBase64(vec.Auth.BodyB64);
        Assert.Equal(vec.Auth.BodySha256Hex, SnapBeamCrypto.Sha256Hex(body));

        var canonical = SnapBeamCrypto.AuthCanonical(
            vec.Auth.Method, vec.Auth.Path, vec.Auth.BodySha256Hex, vec.Auth.TimestampMs, vec.Auth.Nonce);
        Assert.Equal(vec.Auth.Canonical, canonical);

        var sig = SnapBeamCrypto.SignAuthRequest(
            vec.Alice.ToIdentity(), vec.Auth.Method, vec.Auth.Path, body, vec.Auth.TimestampMs, vec.Auth.Nonce);
        Assert.Equal(vec.Auth.SignatureB64, sig);
        Assert.True(SnapBeamCrypto.VerifyCanonical(canonical, sig, vec.Alice.SignPubB64));
        Assert.False(SnapBeamCrypto.VerifyCanonical(canonical + "x", sig, vec.Alice.SignPubB64));
    }

    [Fact]
    public void DeviceCertVector_MatchesByteForByte()
    {
        var vec = LoadVectors();
        var canonical = SnapBeamCrypto.DeviceCertCanonical(
            vec.DeviceCert.VaultId,
            vec.DeviceCert.DeviceId,
            vec.DeviceCert.Platform,
            vec.Bob.SignPubB64,
            vec.Bob.KxPubB64,
            vec.DeviceCert.IssuerDeviceId,
            vec.DeviceCert.IssuedAt);
        Assert.Equal(vec.DeviceCert.Canonical, canonical);

        var cert = SnapBeamCrypto.SignDeviceCert(
            vec.DeviceCert.VaultId,
            vec.DeviceCert.DeviceId,
            vec.DeviceCert.Platform,
            vec.Bob.SignPubB64,
            vec.Bob.KxPubB64,
            vec.Alice.ToIdentity(),
            vec.DeviceCert.IssuedAt);
        Assert.Equal(vec.DeviceCert.SignatureB64, cert.Signature);
        Assert.True(SnapBeamCrypto.VerifyDeviceCert(cert, vec.Alice.SignPubB64));
    }

    [Fact]
    public void SasVector_MatchesGoldenCode()
    {
        var vec = LoadVectors();
        var input = SnapBeamCrypto.SasInput(vec.VaultId, vec.Bob.DeviceId, vec.Bob.SignPubB64, vec.Bob.KxPubB64);
        Assert.Equal(vec.Sas.Input, input);

        var code = SnapBeamCrypto.ComputeSas(vec.VaultId, vec.Bob.DeviceId, vec.Bob.SignPubB64, vec.Bob.KxPubB64);
        Assert.Equal(vec.Sas.SasCode, code);
        Assert.Equal("121 533", SnapBeamCrypto.FormatSasGrouped(code));
    }

    [Fact]
    public void KeyWrapVector_MatchesByteForByteAndUnwraps()
    {
        var vec = LoadVectors();
        var ephPriv = SnapBeamCrypto.DecodeBase64(vec.KeyWrap.EphPrivB64, "eph_priv", 32);
        var ephPub = SnapBeamCrypto.DecodeBase64(vec.KeyWrap.EphPubB64, "eph_pub", 32);
        var bobKxPub = SnapBeamCrypto.DecodeBase64(vec.Bob.KxPubB64, "bob_kx_pub", 32);
        var bobKxPriv = SnapBeamCrypto.DecodeBase64(vec.Bob.KxPrivB64, "bob_kx_priv", 32);
        var nonce = SnapBeamCrypto.DecodeBase64(vec.KeyWrap.NonceB64, "nonce", 12);
        var epochKey = SnapBeamCrypto.DecodeBase64(vec.KeyWrap.EpochKeyB64, "epoch_key", 32);

        var sharedSender = SnapBeamCrypto.EcdhSharedSecret(ephPriv, bobKxPub);
        Assert.Equal(vec.KeyWrap.SharedSecretB64, Convert.ToBase64String(sharedSender));

        var sharedReceiver = SnapBeamCrypto.EcdhSharedSecret(bobKxPriv, ephPub);
        Assert.Equal(sharedSender, sharedReceiver);

        var wrapKey = SnapBeamCrypto.DeriveWrapKey(
            sharedSender, vec.VaultId, vec.KeyWrap.Epoch, vec.KeyWrap.TargetDeviceId);
        Assert.Equal(vec.KeyWrap.WrapKeyB64, Convert.ToBase64String(wrapKey));

        var aad = SnapBeamCrypto.KeyWrapAad(
            vec.VaultId, vec.KeyWrap.Epoch, vec.KeyWrap.SenderDeviceId, vec.KeyWrap.TargetDeviceId);
        Assert.Equal(vec.KeyWrap.Aad, Encoding.UTF8.GetString(aad));

        var wrapped = SnapBeamCrypto.WrapEpochKey(
            epochKey,
            vec.VaultId,
            vec.KeyWrap.Epoch,
            vec.Alice.ToIdentity(),
            vec.KeyWrap.TargetDeviceId,
            vec.Bob.KxPubB64,
            ephemeralPrivateKeyRaw: ephPriv,
            nonce12: nonce);

        Assert.Equal(vec.KeyWrap.EphPubB64, wrapped.EphPub);
        Assert.Equal(vec.KeyWrap.CiphertextB64, wrapped.Ciphertext);
        Assert.Equal(vec.KeyWrap.SigCanonical, SnapBeamCrypto.KeyWrapSigCanonical(
            wrapped.VaultId, wrapped.Epoch, wrapped.SenderDeviceId, wrapped.TargetDeviceId,
            wrapped.EphPub, wrapped.Nonce, wrapped.Ciphertext));
        Assert.Equal(vec.KeyWrap.SignatureB64, wrapped.Signature);

        var unwrapped = SnapBeamCrypto.UnwrapEpochKey(wrapped, vec.Bob.KxPrivB64, vec.Alice.SignPubB64);
        Assert.Equal(epochKey, unwrapped);
    }

    [Fact]
    public void ItemEncryptionVector_MatchesByteForByteAndDecrypts()
    {
        var vec = LoadVectors();
        var iv = vec.ItemEncryption;
        var epochKey = SnapBeamCrypto.DecodeBase64(vec.KeyWrap.EpochKeyB64, "epoch_key", 32);
        var nonce = SnapBeamCrypto.DecodeBase64(iv.NonceB64, "nonce", 12);
        var rawContent = SnapBeamCrypto.DecodeBase64(iv.RawContentB64, "raw_content");

        var itemKey = SnapBeamCrypto.DeriveItemKey(epochKey, vec.VaultId, iv.ItemId);
        Assert.Equal(iv.ItemKeyB64, Convert.ToBase64String(itemKey));

        var aad = SnapBeamCrypto.ItemAad(vec.VaultId, iv.ItemId, iv.SenderDeviceId, iv.Epoch, iv.Kind);
        Assert.Equal(iv.Aad, Encoding.UTF8.GetString(aad));

        var bundle = SnapBeamCrypto.EncryptAndSignSyncItem(
            vaultId: vec.VaultId,
            senderIdentity: vec.Alice.ToIdentity(),
            epoch: iv.Epoch,
            epochKey32: epochKey,
            kind: iv.Kind,
            rawContent: rawContent,
            mime: "text/plain; charset=utf-8",
            filename: "",
            originApp: "com.apple.Terminal",
            route: ItemRoutes.Clipboard,
            burnAfterRead: iv.BurnAfterRead,
            expiresAt: iv.ExpiresAt,
            itemId: iv.ItemId,
            nonce12: nonce);

        var expectedMeta = JsonSerializer.Deserialize<ItemMeta>(iv.MetaJson, SnapBeamJson.WireOptions)!;
        Assert.Equal(expectedMeta, bundle.Meta);

        var frame = SnapBeamCrypto.EncodePlaintextFrame(bundle.Meta, rawContent);
        Assert.Equal(iv.PlaintextFrameB64, Convert.ToBase64String(frame));
        Assert.Equal(iv.CiphertextB64, Convert.ToBase64String(bundle.Ciphertext));
        Assert.Equal(iv.CiphertextSha256Hex, bundle.Item.CiphertextSha256);
        Assert.Equal(iv.SigCanonical, SnapBeamCrypto.ItemSigCanonical(
            bundle.Item.VaultId, bundle.Item.ItemId, bundle.Item.SenderDeviceId, bundle.Item.Epoch,
            bundle.Item.Kind, bundle.Item.BlobId, bundle.Item.Nonce, bundle.Item.CiphertextSha256,
            bundle.Item.ExpiresAt, bundle.Item.BurnAfterRead));
        Assert.Equal(iv.SignatureB64, bundle.Item.Signature);

        var (decMeta, decContent) = SnapBeamCrypto.VerifyAndDecryptSyncItem(
            bundle.Item, bundle.Ciphertext, epochKey, vec.Alice.SignPubB64);
        Assert.Equal(expectedMeta, decMeta);
        Assert.Equal(rawContent, decContent);
    }

    [Fact]
    public void RevokeVector_MatchesByteForByte()
    {
        var vec = LoadVectors();
        var canonical = SnapBeamCrypto.RevokeCanonical(
            vec.VaultId,
            vec.Revoke.TargetDeviceId,
            vec.Revoke.NewEpoch,
            vec.Revoke.IssuerDeviceId,
            vec.Revoke.IssuedAt);
        Assert.Equal(vec.Revoke.Canonical, canonical);

        var stmt = SnapBeamCrypto.SignRevokeStatement(
            vec.VaultId,
            vec.Revoke.TargetDeviceId,
            vec.Revoke.NewEpoch,
            vec.Alice.ToIdentity(),
            vec.Revoke.IssuedAt);
        Assert.Equal(vec.Revoke.SignatureB64, stmt.Signature);
        Assert.True(SnapBeamCrypto.VerifyRevokeStatement(stmt, vec.Alice.SignPubB64));
    }
}
