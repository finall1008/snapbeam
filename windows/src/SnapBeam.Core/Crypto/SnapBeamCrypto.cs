using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using SnapBeam.Core.Models;

namespace SnapBeam.Core.Crypto;

public sealed class SnapBeamCryptoException : Exception
{
    public SnapBeamCryptoException(string message, Exception? inner = null)
        : base(message, inner)
    {
    }
}

public sealed record EncryptedItemBundle(
    SyncItem Item,
    byte[] Ciphertext,
    ItemMeta Meta,
    bool IsBlobUploadRequired);

public static class SnapBeamCrypto
{
    public const int InlineCiphertextLimit = 65_536;
    public const int MaxBlobSize = 26_214_400;
    public const int GcmNonceSize = 12;
    public const int GcmTagSize = 16;
    public const int KeySize = 32;
    public const string EmptySha256Hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private static readonly byte[] KeyWrapSalt = Encoding.UTF8.GetBytes("snapbeam-keywrap-salt-v1");
    private static readonly byte[] ItemSalt = Encoding.UTF8.GetBytes("snapbeam-item-salt-v1");

    // Identity & Random Primitives

    public static DeviceIdentity GenerateIdentity(
        string name,
        string? deviceId = null,
        string platform = DevicePlatforms.Windows)
    {
        var signSeed = RandomNumberGenerator.GetBytes(KeySize);
        var signPriv = new Ed25519PrivateKeyParameters(signSeed, 0);
        var signPub = signPriv.GeneratePublicKey().GetEncoded();

        var kxScalar = RandomNumberGenerator.GetBytes(KeySize);
        var kxPriv = new X25519PrivateKeyParameters(kxScalar, 0);
        var kxPub = kxPriv.GeneratePublicKey().GetEncoded();

        return new DeviceIdentity
        {
            DeviceId = string.IsNullOrWhiteSpace(deviceId) ? Guid.NewGuid().ToString("D").ToLowerInvariant() : deviceId,
            Name = string.IsNullOrWhiteSpace(name) ? Environment.MachineName : name.Trim(),
            Platform = platform,
            SignPrivB64 = Convert.ToBase64String(signPriv.GetEncoded()),
            SignPubB64 = Convert.ToBase64String(signPub),
            KxPrivB64 = Convert.ToBase64String(kxPriv.GetEncoded()),
            KxPubB64 = Convert.ToBase64String(kxPub),
        };
    }

    public static byte[] DeriveEd25519PublicKey(byte[] seed32)
    {
        EnsureLength(seed32, KeySize, "Ed25519 private seed");
        return new Ed25519PrivateKeyParameters(seed32, 0).GeneratePublicKey().GetEncoded();
    }

    public static byte[] DeriveX25519PublicKey(byte[] scalar32)
    {
        EnsureLength(scalar32, KeySize, "X25519 private scalar");
        return new X25519PrivateKeyParameters(scalar32, 0).GeneratePublicKey().GetEncoded();
    }

    public static byte[] GenerateSymmetricKey() => RandomNumberGenerator.GetBytes(KeySize);

    public static byte[] GenerateNonce() => RandomNumberGenerator.GetBytes(GcmNonceSize);

    // Encoding & Hashing

    public static byte[] DecodeBase64(string value, string label = "data", int? exactLength = null)
    {
        byte[] raw;
        try
        {
            raw = Convert.FromBase64String(value);
        }
        catch (FormatException ex)
        {
            throw new SnapBeamCryptoException($"Invalid base64 encoding for {label}.", ex);
        }

        if (exactLength.HasValue && raw.Length != exactLength.Value)
        {
            throw new SnapBeamCryptoException(
                $"Invalid {label} length: expected {exactLength.Value} bytes, got {raw.Length}.");
        }

        return raw;
    }

    public static byte[] Sha256Bytes(ReadOnlySpan<byte> data) => SHA256.HashData(data);

    public static string Sha256Hex(ReadOnlySpan<byte> data) => Convert.ToHexStringLower(SHA256.HashData(data));

    // Ed25519 Signing & Verification

    public static byte[] SignEd25519(byte[] message, byte[] privateSeed32)
    {
        EnsureLength(privateSeed32, KeySize, "Ed25519 private seed");
        var priv = new Ed25519PrivateKeyParameters(privateSeed32, 0);
        var signer = new Ed25519Signer();
        signer.Init(true, priv);
        signer.BlockUpdate(message, 0, message.Length);
        return signer.GenerateSignature();
    }

    public static string SignCanonical(string canonical, string privateKeyB64)
    {
        var seed = DecodeBase64(privateKeyB64, "sign_priv", KeySize);
        var sig = SignEd25519(Encoding.UTF8.GetBytes(canonical), seed);
        return Convert.ToBase64String(sig);
    }

    public static bool VerifyEd25519(byte[] signature64, byte[] message, byte[] publicKey32)
    {
        if (signature64.Length != 64 || publicKey32.Length != KeySize)
        {
            return false;
        }

        try
        {
            var pub = new Ed25519PublicKeyParameters(publicKey32, 0);
            var verifier = new Ed25519Signer();
            verifier.Init(false, pub);
            verifier.BlockUpdate(message, 0, message.Length);
            return verifier.VerifySignature(signature64);
        }
        catch
        {
            return false;
        }
    }

    public static bool VerifyCanonical(string canonical, string signatureB64, string publicKeyB64)
    {
        try
        {
            var sig = Convert.FromBase64String(signatureB64);
            var pub = Convert.FromBase64String(publicKeyB64);
            return VerifyEd25519(sig, Encoding.UTF8.GetBytes(canonical), pub);
        }
        catch
        {
            return false;
        }
    }

    // X25519 & HKDF-SHA256

    public static byte[] EcdhSharedSecret(byte[] privateScalar32, byte[] peerPublicKey32)
    {
        EnsureLength(privateScalar32, KeySize, "X25519 private key");
        EnsureLength(peerPublicKey32, KeySize, "X25519 peer public key");

        var priv = new X25519PrivateKeyParameters(privateScalar32, 0);
        var pub = new X25519PublicKeyParameters(peerPublicKey32, 0);
        var agreement = new X25519Agreement();
        agreement.Init(priv);

        var shared = new byte[agreement.AgreementSize];
        agreement.CalculateAgreement(pub, shared, 0);

        // Reject all-zero low-order shared secret per RFC 7748 §6.1
        var allZero = 0;
        for (var i = 0; i < shared.Length; i++)
        {
            allZero |= shared[i];
        }
        if (allZero == 0)
        {
            throw new SnapBeamCryptoException("X25519 shared secret is all zeros (invalid peer public key).");
        }

        return shared;
    }

    public static byte[] HkdfSha256(byte[] ikm, byte[] salt, byte[] info, int outputByteCount = KeySize)
    {
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, outputByteCount, salt, info);
    }

    // AES-256-GCM (ciphertext || 16B tag)

    public static byte[] AesGcmEncrypt(byte[] key32, byte[] nonce12, byte[] plaintext, byte[] aad)
    {
        EnsureLength(key32, KeySize, "AES-256-GCM key");
        EnsureLength(nonce12, GcmNonceSize, "AES-256-GCM nonce");

        var output = new byte[plaintext.Length + GcmTagSize];
        var ciphertextSpan = output.AsSpan(0, plaintext.Length);
        var tagSpan = output.AsSpan(plaintext.Length, GcmTagSize);

        using var gcm = new AesGcm(key32, GcmTagSize);
        gcm.Encrypt(nonce12, plaintext, ciphertextSpan, tagSpan, aad);
        return output;
    }

    public static byte[] AesGcmDecrypt(byte[] key32, byte[] nonce12, byte[] ciphertextAndTag, byte[] aad)
    {
        EnsureLength(key32, KeySize, "AES-256-GCM key");
        EnsureLength(nonce12, GcmNonceSize, "AES-256-GCM nonce");
        if (ciphertextAndTag.Length < GcmTagSize)
        {
            throw new SnapBeamCryptoException("Ciphertext shorter than 16-byte GCM tag.");
        }

        var cipherLen = ciphertextAndTag.Length - GcmTagSize;
        var plaintext = new byte[cipherLen];

        using var gcm = new AesGcm(key32, GcmTagSize);
        try
        {
            gcm.Decrypt(
                nonce12,
                ciphertextAndTag.AsSpan(0, cipherLen),
                ciphertextAndTag.AsSpan(cipherLen, GcmTagSize),
                plaintext,
                aad);
            return plaintext;
        }
        catch (CryptographicException ex)
        {
            throw new SnapBeamCryptoException("AES-256-GCM authentication or decryption failed.", ex);
        }
    }

    // 3.1 HTTP / WS Auth Signature

    public static string AuthCanonical(
        string method,
        string pathWithQuery,
        string bodySha256Hex,
        long timestampMs,
        string nonce)
    {
        return string.Join('\n',
            "snapbeam-auth-v1",
            method.ToUpperInvariant(),
            pathWithQuery,
            bodySha256Hex,
            timestampMs.ToString(CultureInfo.InvariantCulture),
            nonce);
    }

    public static string SignAuthRequest(
        DeviceIdentity identity,
        string method,
        string pathWithQuery,
        ReadOnlySpan<byte> body,
        long timestampMs,
        string nonce)
    {
        var bodyHash = Sha256Hex(body);
        var canonical = AuthCanonical(method, pathWithQuery, bodyHash, timestampMs, nonce);
        return SignCanonical(canonical, identity.SignPrivB64);
    }

    // 3.2 DeviceCert & Register Signature

    public static string DeviceCertCanonical(
        string vaultId,
        string deviceId,
        string platform,
        string signPubB64,
        string kxPubB64,
        string issuerDeviceId,
        long issuedAt)
    {
        return string.Join('\n',
            "snapbeam-device-cert-v1",
            vaultId,
            deviceId,
            platform,
            signPubB64,
            kxPubB64,
            issuerDeviceId,
            issuedAt.ToString(CultureInfo.InvariantCulture));
    }

    public static DeviceCert SignDeviceCert(
        string vaultId,
        string deviceId,
        string platform,
        string signPubB64,
        string kxPubB64,
        DeviceIdentity issuerIdentity,
        long issuedAt)
    {
        var canonical = DeviceCertCanonical(
            vaultId,
            deviceId,
            platform,
            signPubB64,
            kxPubB64,
            issuerIdentity.DeviceId,
            issuedAt);
        var signature = SignCanonical(canonical, issuerIdentity.SignPrivB64);
        return new DeviceCert
        {
            VaultId = vaultId,
            DeviceId = deviceId,
            Platform = platform,
            SignPub = signPubB64,
            KxPub = kxPubB64,
            IssuerDeviceId = issuerIdentity.DeviceId,
            IssuedAt = issuedAt,
            Signature = signature,
        };
    }

    public static bool VerifyDeviceCert(DeviceCert cert, string issuerSignPubB64)
    {
        var canonical = DeviceCertCanonical(
            cert.VaultId,
            cert.DeviceId,
            cert.Platform,
            cert.SignPub,
            cert.KxPub,
            cert.IssuerDeviceId,
            cert.IssuedAt);
        return VerifyCanonical(canonical, cert.Signature, issuerSignPubB64);
    }

    public static string RegisterCanonical(
        string pairCode,
        string deviceId,
        string platform,
        string name,
        string signPubB64,
        string kxPubB64,
        long issuedAt)
    {
        return string.Join('\n',
            "snapbeam-register-v1",
            pairCode,
            deviceId,
            platform,
            name,
            signPubB64,
            kxPubB64,
            issuedAt.ToString(CultureInfo.InvariantCulture));
    }

    public static RegisterDeviceRequest SignRegisterRequest(
        string pairCode,
        DeviceIdentity identity,
        long issuedAt)
    {
        var canonical = RegisterCanonical(
            pairCode,
            identity.DeviceId,
            identity.Platform,
            identity.Name,
            identity.SignPubB64,
            identity.KxPubB64,
            issuedAt);
        var signature = SignCanonical(canonical, identity.SignPrivB64);
        return new RegisterDeviceRequest
        {
            PairCode = pairCode,
            DeviceId = identity.DeviceId,
            Name = identity.Name,
            Platform = identity.Platform,
            SignPub = identity.SignPubB64,
            KxPub = identity.KxPubB64,
            IssuedAt = issuedAt,
            Signature = signature,
        };
    }

    public static bool VerifyRegisterRequest(RegisterDeviceRequest req)
    {
        var canonical = RegisterCanonical(
            req.PairCode,
            req.DeviceId,
            req.Platform,
            req.Name,
            req.SignPub,
            req.KxPub,
            req.IssuedAt);
        return VerifyCanonical(canonical, req.Signature, req.SignPub);
    }

    // 3.3 6-Digit SAS Safety Number

    public static string SasInput(string vaultId, string deviceId, string signPubB64, string kxPubB64)
    {
        return string.Join('\n',
            "snapbeam-sas-v1",
            vaultId,
            deviceId,
            signPubB64,
            kxPubB64);
    }

    public static string ComputeSas(string vaultId, string deviceId, string signPubB64, string kxPubB64)
    {
        var input = SasInput(vaultId, deviceId, signPubB64, kxPubB64);
        var hash = Sha256Bytes(Encoding.UTF8.GetBytes(input));
        var prefixVal = BinaryPrimitives.ReadUInt32BigEndian(hash.AsSpan(0, 4));
        var codeNum = prefixVal % 1_000_000u;
        return codeNum.ToString("D6", CultureInfo.InvariantCulture);
    }

    public static string FormatSasGrouped(string? rawSas)
    {
        if (string.IsNullOrWhiteSpace(rawSas))
        {
            return "--- ---";
        }

        var trimmed = rawSas.Trim();
        return trimmed.Length == 6 ? $"{trimmed[..3]} {trimmed[3..]}" : trimmed;
    }

    // 3.4 EpochKey KeyWrap

    public static byte[] DeriveWrapKey(byte[] sharedSecret, string vaultId, int epoch, string targetDeviceId)
    {
        var info = Encoding.UTF8.GetBytes($"snapbeam-keywrap-v1:{vaultId}:{epoch}:{targetDeviceId}");
        return HkdfSha256(sharedSecret, KeyWrapSalt, info, KeySize);
    }

    public static byte[] KeyWrapAad(string vaultId, int epoch, string senderDeviceId, string targetDeviceId)
    {
        return Encoding.UTF8.GetBytes($"keywrap:{vaultId}:{epoch}:{senderDeviceId}:{targetDeviceId}");
    }

    public static string KeyWrapSigCanonical(
        string vaultId,
        int epoch,
        string senderDeviceId,
        string targetDeviceId,
        string ephPubB64,
        string nonceB64,
        string ciphertextB64)
    {
        return string.Join('\n',
            "snapbeam-keywrap-sig-v1",
            vaultId,
            epoch.ToString(CultureInfo.InvariantCulture),
            senderDeviceId,
            targetDeviceId,
            ephPubB64,
            nonceB64,
            ciphertextB64);
    }

    public static KeyWrap WrapEpochKey(
        byte[] epochKey32,
        string vaultId,
        int epoch,
        DeviceIdentity senderIdentity,
        string targetDeviceId,
        string targetKxPubB64,
        byte[]? ephemeralPrivateKeyRaw = null,
        byte[]? nonce12 = null)
    {
        EnsureLength(epochKey32, KeySize, "epoch_key");

        var ephPrivRaw = ephemeralPrivateKeyRaw ?? RandomNumberGenerator.GetBytes(KeySize);
        EnsureLength(ephPrivRaw, KeySize, "ephemeral private key");

        var ephPubRaw = DeriveX25519PublicKey(ephPrivRaw);
        var ephPubB64 = Convert.ToBase64String(ephPubRaw);
        var targetKxPub = DecodeBase64(targetKxPubB64, "target_kx_pub", KeySize);

        var shared = EcdhSharedSecret(ephPrivRaw, targetKxPub);
        var wrapKey = DeriveWrapKey(shared, vaultId, epoch, targetDeviceId);
        var nonce = nonce12 ?? GenerateNonce();
        var aad = KeyWrapAad(vaultId, epoch, senderIdentity.DeviceId, targetDeviceId);
        var ciphertext = AesGcmEncrypt(wrapKey, nonce, epochKey32, aad);

        var nonceB64 = Convert.ToBase64String(nonce);
        var ciphertextB64 = Convert.ToBase64String(ciphertext);
        var canonical = KeyWrapSigCanonical(
            vaultId,
            epoch,
            senderIdentity.DeviceId,
            targetDeviceId,
            ephPubB64,
            nonceB64,
            ciphertextB64);
        var signature = SignCanonical(canonical, senderIdentity.SignPrivB64);

        return new KeyWrap
        {
            VaultId = vaultId,
            Epoch = epoch,
            SenderDeviceId = senderIdentity.DeviceId,
            TargetDeviceId = targetDeviceId,
            EphPub = ephPubB64,
            Nonce = nonceB64,
            Ciphertext = ciphertextB64,
            Signature = signature,
        };
    }

    public static byte[] UnwrapEpochKey(KeyWrap wrap, string recipientKxPrivB64, string senderSignPubB64)
    {
        var canonical = KeyWrapSigCanonical(
            wrap.VaultId,
            wrap.Epoch,
            wrap.SenderDeviceId,
            wrap.TargetDeviceId,
            wrap.EphPub,
            wrap.Nonce,
            wrap.Ciphertext);

        if (!VerifyCanonical(canonical, wrap.Signature, senderSignPubB64))
        {
            throw new SnapBeamCryptoException("KeyWrap Ed25519 signature verification failed.");
        }

        var myKxPriv = DecodeBase64(recipientKxPrivB64, "kx_priv", KeySize);
        var ephPub = DecodeBase64(wrap.EphPub, "eph_pub", KeySize);
        var nonce = DecodeBase64(wrap.Nonce, "nonce", GcmNonceSize);
        var ciphertext = DecodeBase64(wrap.Ciphertext, "ciphertext");

        var shared = EcdhSharedSecret(myKxPriv, ephPub);
        var wrapKey = DeriveWrapKey(shared, wrap.VaultId, wrap.Epoch, wrap.TargetDeviceId);
        var aad = KeyWrapAad(wrap.VaultId, wrap.Epoch, wrap.SenderDeviceId, wrap.TargetDeviceId);

        var epochKey = AesGcmDecrypt(wrapKey, nonce, ciphertext, aad);
        EnsureLength(epochKey, KeySize, "unwrapped epoch_key");
        return epochKey;
    }

    // 3.5 SyncItem Encryption & Signing

    public static byte[] DeriveItemKey(byte[] epochKey32, string vaultId, string itemId)
    {
        EnsureLength(epochKey32, KeySize, "epoch_key");
        var info = Encoding.UTF8.GetBytes($"snapbeam-item-key-v1:{vaultId}:{itemId}");
        return HkdfSha256(epochKey32, ItemSalt, info, KeySize);
    }

    public static byte[] EncodeMetaJson(ItemMeta meta)
    {
        return JsonSerializer.SerializeToUtf8Bytes(meta, SnapBeamJson.WireOptions);
    }

    public static byte[] EncodePlaintextFrame(ItemMeta meta, byte[] rawContent)
    {
        return EncodePlaintextFrame(EncodeMetaJson(meta), rawContent);
    }

    public static byte[] EncodePlaintextFrame(byte[] metaJsonBytes, byte[] rawContent)
    {
        var frame = new byte[4 + metaJsonBytes.Length + rawContent.Length];
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(0, 4), (uint)metaJsonBytes.Length);
        Buffer.BlockCopy(metaJsonBytes, 0, frame, 4, metaJsonBytes.Length);
        Buffer.BlockCopy(rawContent, 0, frame, 4 + metaJsonBytes.Length, rawContent.Length);
        return frame;
    }

    public static (ItemMeta Meta, byte[] RawContent) DecodePlaintextFrame(byte[] frame)
    {
        if (frame.Length < 4)
        {
            throw new SnapBeamCryptoException("Plaintext frame shorter than 4 bytes.");
        }

        var metaLen = BinaryPrimitives.ReadUInt32BigEndian(frame.AsSpan(0, 4));
        if (metaLen == 0 || 4L + metaLen > frame.Length)
        {
            throw new SnapBeamCryptoException($"Invalid metadata length in plaintext frame: {metaLen}.");
        }

        var metaSpan = frame.AsSpan(4, (int)metaLen);
        var meta = JsonSerializer.Deserialize<ItemMeta>(metaSpan, SnapBeamJson.WireOptions)
            ?? throw new SnapBeamCryptoException("Failed to deserialize ItemMeta.");

        var rawLen = frame.Length - 4 - (int)metaLen;
        var rawContent = new byte[rawLen];
        Buffer.BlockCopy(frame, 4 + (int)metaLen, rawContent, 0, rawLen);

        var actualHash = Sha256Hex(rawContent);
        if (!string.Equals(actualHash, meta.ContentSha256, StringComparison.Ordinal))
        {
            throw new SnapBeamCryptoException("Decrypted content SHA-256 mismatch.");
        }

        return (meta, rawContent);
    }

    public static byte[] ItemAad(string vaultId, string itemId, string senderDeviceId, int epoch, string kind)
    {
        return Encoding.UTF8.GetBytes($"item:{vaultId}:{itemId}:{senderDeviceId}:{epoch}:{kind}");
    }

    public static string ItemSigCanonical(
        string vaultId,
        string itemId,
        string senderDeviceId,
        int epoch,
        string kind,
        string blobId,
        string nonceB64,
        string ciphertextSha256Hex,
        long expiresAt,
        bool burnAfterRead)
    {
        return string.Join('\n',
            "snapbeam-item-v1",
            vaultId,
            itemId,
            senderDeviceId,
            epoch.ToString(CultureInfo.InvariantCulture),
            kind,
            blobId,
            nonceB64,
            ciphertextSha256Hex,
            expiresAt.ToString(CultureInfo.InvariantCulture),
            burnAfterRead ? "true" : "false");
    }

    public static EncryptedItemBundle EncryptAndSignSyncItem(
        string vaultId,
        DeviceIdentity senderIdentity,
        int epoch,
        byte[] epochKey32,
        string kind,
        byte[] rawContent,
        string mime,
        string filename = "",
        string originApp = "dev.finall.snapbeam.windows",
        string route = ItemRoutes.Clipboard,
        bool burnAfterRead = false,
        long expiresAt = 0,
        string? itemId = null,
        Func<string>? blobIdProvider = null,
        byte[]? nonce12 = null)
    {
        var effectiveItemId = string.IsNullOrWhiteSpace(itemId)
            ? Guid.NewGuid().ToString("D").ToLowerInvariant()
            : itemId;

        var meta = new ItemMeta
        {
            Mime = mime,
            Filename = filename,
            OriginApp = originApp,
            ContentSha256 = Sha256Hex(rawContent),
            Route = route,
            BurnAfterRead = burnAfterRead,
        };

        var frame = EncodePlaintextFrame(meta, rawContent);
        var itemKey = DeriveItemKey(epochKey32, vaultId, effectiveItemId);
        var nonce = nonce12 ?? GenerateNonce();
        var aad = ItemAad(vaultId, effectiveItemId, senderIdentity.DeviceId, epoch, kind);
        var ciphertext = AesGcmEncrypt(itemKey, nonce, frame, aad);

        var ciphertextSha = Sha256Hex(ciphertext);
        var nonceB64 = Convert.ToBase64String(nonce);

        var isBlob = ciphertext.Length > InlineCiphertextLimit;
        var blobId = isBlob
            ? (blobIdProvider?.Invoke() ?? Guid.NewGuid().ToString("D").ToLowerInvariant())
            : string.Empty;
        var blobSize = isBlob ? ciphertext.Length : 0L;
        var inlinePayload = isBlob ? string.Empty : Convert.ToBase64String(ciphertext);

        var canonical = ItemSigCanonical(
            vaultId,
            effectiveItemId,
            senderIdentity.DeviceId,
            epoch,
            kind,
            blobId,
            nonceB64,
            ciphertextSha,
            expiresAt,
            burnAfterRead);
        var signature = SignCanonical(canonical, senderIdentity.SignPrivB64);

        var item = new SyncItem
        {
            ItemId = effectiveItemId,
            VaultId = vaultId,
            SenderDeviceId = senderIdentity.DeviceId,
            Epoch = epoch,
            Kind = kind,
            BlobId = blobId,
            BlobSize = blobSize,
            InlinePayload = inlinePayload,
            Nonce = nonceB64,
            CiphertextSha256 = ciphertextSha,
            ExpiresAt = expiresAt,
            BurnAfterRead = burnAfterRead,
            Signature = signature,
        };

        return new EncryptedItemBundle(item, ciphertext, meta, isBlob);
    }

    public static bool VerifySyncItemSignature(SyncItem item, string senderSignPubB64)
    {
        var canonical = ItemSigCanonical(
            item.VaultId,
            item.ItemId,
            item.SenderDeviceId,
            item.Epoch,
            item.Kind,
            item.BlobId,
            item.Nonce,
            item.CiphertextSha256,
            item.ExpiresAt,
            item.BurnAfterRead);
        return VerifyCanonical(canonical, item.Signature, senderSignPubB64);
    }

    public static (ItemMeta Meta, byte[] RawContent) VerifyAndDecryptSyncItem(
        SyncItem item,
        byte[] ciphertext,
        byte[] epochKey32,
        string senderSignPubB64)
    {
        if (!VerifySyncItemSignature(item, senderSignPubB64))
        {
            throw new SnapBeamCryptoException("SyncItem Ed25519 signature verification failed.");
        }

        if (!string.Equals(Sha256Hex(ciphertext), item.CiphertextSha256, StringComparison.Ordinal))
        {
            throw new SnapBeamCryptoException("SyncItem ciphertext SHA-256 mismatch.");
        }

        var itemKey = DeriveItemKey(epochKey32, item.VaultId, item.ItemId);
        var nonce = DecodeBase64(item.Nonce, "item_nonce", GcmNonceSize);
        var aad = ItemAad(item.VaultId, item.ItemId, item.SenderDeviceId, item.Epoch, item.Kind);
        var frame = AesGcmDecrypt(itemKey, nonce, ciphertext, aad);
        return DecodePlaintextFrame(frame);
    }

    // 3.6 Revoke Statement

    public static string RevokeCanonical(
        string vaultId,
        string targetDeviceId,
        int newEpoch,
        string issuerDeviceId,
        long issuedAt)
    {
        return string.Join('\n',
            "snapbeam-revoke-v1",
            vaultId,
            targetDeviceId,
            newEpoch.ToString(CultureInfo.InvariantCulture),
            issuerDeviceId,
            issuedAt.ToString(CultureInfo.InvariantCulture));
    }

    public static RevokeStatement SignRevokeStatement(
        string vaultId,
        string targetDeviceId,
        int newEpoch,
        DeviceIdentity issuerIdentity,
        long issuedAt)
    {
        var canonical = RevokeCanonical(
            vaultId,
            targetDeviceId,
            newEpoch,
            issuerIdentity.DeviceId,
            issuedAt);
        var signature = SignCanonical(canonical, issuerIdentity.SignPrivB64);
        return new RevokeStatement
        {
            VaultId = vaultId,
            TargetDeviceId = targetDeviceId,
            NewEpoch = newEpoch,
            IssuerDeviceId = issuerIdentity.DeviceId,
            IssuedAt = issuedAt,
            Signature = signature,
        };
    }

    public static bool VerifyRevokeStatement(RevokeStatement stmt, string issuerSignPubB64)
    {
        var canonical = RevokeCanonical(
            stmt.VaultId,
            stmt.TargetDeviceId,
            stmt.NewEpoch,
            stmt.IssuerDeviceId,
            stmt.IssuedAt);
        return VerifyCanonical(canonical, stmt.Signature, issuerSignPubB64);
    }

    private static void EnsureLength(byte[] data, int expected, string label)
    {
        if (data.Length != expected)
        {
            throw new SnapBeamCryptoException($"Invalid {label} length: expected {expected} bytes, got {data.Length}.");
        }
    }
}
