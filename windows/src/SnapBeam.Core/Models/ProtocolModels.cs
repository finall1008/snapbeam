using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SnapBeam.Core.Models;

public static class SnapBeamJson
{
    public static readonly JsonSerializerOptions WireOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    };

    public static readonly JsonSerializerOptions StorageOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
    };
}

public static class DevicePlatforms
{
    public const string Windows = "windows";
    public const string MacOS = "macos";
    public const string Android = "android";
    public const string Linux = "linux";
    public const string Cli = "cli";
}

public static class DeviceStatuses
{
    public const string Pending = "pending";
    public const string Active = "active";
    public const string Revoked = "revoked";
}

public static class ItemKinds
{
    public const string Text = "text";
    public const string Image = "image";
    public const string File = "file";
}

public static class ItemRoutes
{
    public const string Clipboard = "clipboard";
    public const string Inbox = "inbox";
    public const string Agent = "agent";
}

public static class SyncEventTypes
{
    public const string ItemCreated = "item_created";
    public const string ItemDeleted = "item_deleted";
    public const string DevicePending = "device_pending";
    public const string DeviceApproved = "device_approved";
    public const string DeviceRevoked = "device_revoked";
    public const string EpochRotated = "epoch_rotated";
}

public enum ConnectionState
{
    Disconnected,
    Connecting,
    Connected,
}

public sealed record DeviceIdentity
{
    [JsonPropertyName("device_id")]
    public string DeviceId { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("platform")]
    public string Platform { get; set; } = DevicePlatforms.Windows;

    [JsonPropertyName("sign_priv_b64")]
    public string SignPrivB64 { get; set; } = string.Empty;

    [JsonPropertyName("sign_pub_b64")]
    public string SignPubB64 { get; set; } = string.Empty;

    [JsonPropertyName("kx_priv_b64")]
    public string KxPrivB64 { get; set; } = string.Empty;

    [JsonPropertyName("kx_pub_b64")]
    public string KxPubB64 { get; set; } = string.Empty;
}

public sealed record AppConfig
{
    [JsonPropertyName("server_url")]
    public string ServerUrl { get; set; } = "http://127.0.0.1:8787";

    [JsonPropertyName("auto_sync_clipboard")]
    public bool AutoSyncClipboard { get; set; } = true;

    [JsonPropertyName("auto_write_incoming_images")]
    public bool AutoWriteIncomingImages { get; set; } = true;

    [JsonPropertyName("default_ttl_hours")]
    public int DefaultTtlHours { get; set; } = 24;

    [JsonPropertyName("minimize_to_tray_on_close")]
    public bool MinimizeToTrayOnClose { get; set; } = true;
}

public sealed class VaultState
{
    [JsonPropertyName("identity")]
    public DeviceIdentity Identity { get; set; } = new();

    [JsonPropertyName("vault_id")]
    public string? VaultId { get; set; }

    [JsonPropertyName("device_status")]
    public string? DeviceStatus { get; set; }

    [JsonPropertyName("current_epoch")]
    public int CurrentEpoch { get; set; }

    [JsonPropertyName("epoch_keys")]
    public Dictionary<string, string> EpochKeys { get; set; } = new();

    [JsonPropertyName("known_devices")]
    public Dictionary<string, DeviceInfo> KnownDevices { get; set; } = new();

    [JsonPropertyName("last_seq")]
    public long LastSeq { get; set; }

    [JsonPropertyName("config")]
    public AppConfig Config { get; set; } = new();

    [JsonPropertyName("local_device_cert")]
    public DeviceCert? LocalDeviceCert { get; set; }

    [JsonPropertyName("pending_pair_code")]
    public string? PendingPairCode { get; set; }

    [JsonPropertyName("pending_sas_code")]
    public string? PendingSasCode { get; set; }

    public VaultState DeepClone()
    {
        var json = JsonSerializer.Serialize(this, SnapBeamJson.StorageOptions);
        return JsonSerializer.Deserialize<VaultState>(json, SnapBeamJson.StorageOptions) ?? new VaultState();
    }
}

public sealed record BootstrapDevice
{
    [JsonPropertyName("device_id")]
    public string DeviceId { get; init; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; init; } = string.Empty;

    [JsonPropertyName("platform")]
    public string Platform { get; init; } = DevicePlatforms.Windows;

    [JsonPropertyName("sign_pub")]
    public string SignPub { get; init; } = string.Empty;

    [JsonPropertyName("kx_pub")]
    public string KxPub { get; init; } = string.Empty;
}

public sealed record DeviceCert
{
    [JsonPropertyName("vault_id")]
    public string VaultId { get; init; } = string.Empty;

    [JsonPropertyName("device_id")]
    public string DeviceId { get; init; } = string.Empty;

    [JsonPropertyName("platform")]
    public string Platform { get; init; } = string.Empty;

    [JsonPropertyName("sign_pub")]
    public string SignPub { get; init; } = string.Empty;

    [JsonPropertyName("kx_pub")]
    public string KxPub { get; init; } = string.Empty;

    [JsonPropertyName("issuer_device_id")]
    public string IssuerDeviceId { get; init; } = string.Empty;

    [JsonPropertyName("issued_at")]
    public long IssuedAt { get; init; }

    [JsonPropertyName("signature")]
    public string Signature { get; init; } = string.Empty;
}

public sealed record DeviceInfo
{
    [JsonPropertyName("device_id")]
    public string DeviceId { get; init; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; init; } = string.Empty;

    [JsonPropertyName("platform")]
    public string Platform { get; init; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; init; } = DeviceStatuses.Pending;

    [JsonPropertyName("sign_pub")]
    public string SignPub { get; init; } = string.Empty;

    [JsonPropertyName("kx_pub")]
    public string KxPub { get; init; } = string.Empty;

    [JsonPropertyName("sas_code")]
    public string? SasCode { get; init; }

    [JsonPropertyName("created_at")]
    public long? CreatedAt { get; init; }

    [JsonPropertyName("device_cert")]
    public DeviceCert? DeviceCert { get; init; }
}

public sealed record KeyWrap
{
    [JsonPropertyName("vault_id")]
    public string VaultId { get; init; } = string.Empty;

    [JsonPropertyName("epoch")]
    public int Epoch { get; init; }

    [JsonPropertyName("sender_device_id")]
    public string SenderDeviceId { get; init; } = string.Empty;

    [JsonPropertyName("target_device_id")]
    public string TargetDeviceId { get; init; } = string.Empty;

    [JsonPropertyName("eph_pub")]
    public string EphPub { get; init; } = string.Empty;

    [JsonPropertyName("nonce")]
    public string Nonce { get; init; } = string.Empty;

    [JsonPropertyName("ciphertext")]
    public string Ciphertext { get; init; } = string.Empty;

    [JsonPropertyName("signature")]
    public string Signature { get; init; } = string.Empty;
}

public sealed record RevokeStatement
{
    [JsonPropertyName("vault_id")]
    public string VaultId { get; init; } = string.Empty;

    [JsonPropertyName("target_device_id")]
    public string TargetDeviceId { get; init; } = string.Empty;

    [JsonPropertyName("new_epoch")]
    public int NewEpoch { get; init; }

    [JsonPropertyName("issuer_device_id")]
    public string IssuerDeviceId { get; init; } = string.Empty;

    [JsonPropertyName("issued_at")]
    public long IssuedAt { get; init; }

    [JsonPropertyName("signature")]
    public string Signature { get; init; } = string.Empty;
}

public sealed record ItemMeta
{
    [JsonPropertyName("mime")]
    public string Mime { get; init; } = "application/octet-stream";

    [JsonPropertyName("filename")]
    public string Filename { get; init; } = string.Empty;

    [JsonPropertyName("origin_app")]
    public string OriginApp { get; init; } = string.Empty;

    [JsonPropertyName("content_sha256")]
    public string ContentSha256 { get; init; } = string.Empty;

    [JsonPropertyName("route")]
    public string Route { get; init; } = ItemRoutes.Clipboard;

    [JsonPropertyName("burn_after_read")]
    public bool BurnAfterRead { get; init; }
}

public sealed record SyncItem
{
    [JsonPropertyName("item_id")]
    public string ItemId { get; init; } = string.Empty;

    [JsonPropertyName("vault_id")]
    public string VaultId { get; init; } = string.Empty;

    [JsonPropertyName("sender_device_id")]
    public string SenderDeviceId { get; init; } = string.Empty;

    [JsonPropertyName("epoch")]
    public int Epoch { get; init; }

    [JsonPropertyName("kind")]
    public string Kind { get; init; } = ItemKinds.Text;

    [JsonPropertyName("blob_id")]
    public string BlobId { get; init; } = string.Empty;

    [JsonPropertyName("blob_size")]
    public long BlobSize { get; init; }

    [JsonPropertyName("inline_payload")]
    public string InlinePayload { get; init; } = string.Empty;

    [JsonPropertyName("nonce")]
    public string Nonce { get; init; } = string.Empty;

    [JsonPropertyName("ciphertext_sha256")]
    public string CiphertextSha256 { get; init; } = string.Empty;

    [JsonPropertyName("expires_at")]
    public long ExpiresAt { get; init; }

    [JsonPropertyName("burn_after_read")]
    public bool BurnAfterRead { get; init; }

    [JsonPropertyName("signature")]
    public string Signature { get; init; } = string.Empty;
}

public sealed record SyncEvent
{
    [JsonPropertyName("seq")]
    public long Seq { get; init; }

    [JsonPropertyName("type")]
    public string Type { get; init; } = string.Empty;

    [JsonPropertyName("vault_id")]
    public string VaultId { get; init; } = string.Empty;

    [JsonPropertyName("created_at")]
    public long CreatedAt { get; init; }

    [JsonPropertyName("payload")]
    public JsonElement Payload { get; init; }

    public T? DecodePayload<T>()
    {
        if (Payload.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
        {
            return default;
        }
        return Payload.Deserialize<T>(SnapBeamJson.WireOptions);
    }
}

public sealed record ItemDeletedPayload
{
    [JsonPropertyName("item_id")]
    public string ItemId { get; init; } = string.Empty;
}

public sealed record DecryptedItem
{
    public string ItemId { get; init; } = string.Empty;
    public string VaultId { get; init; } = string.Empty;
    public string SenderDeviceId { get; init; } = string.Empty;
    public string SenderName { get; init; } = string.Empty;
    public int Epoch { get; init; }
    public long Seq { get; init; }
    public string Kind { get; init; } = ItemKinds.Text;
    public ItemMeta Meta { get; init; } = new();
    public byte[] RawContent { get; init; } = [];
    public string? LocalFilePath { get; init; }
    public long CreatedAt { get; init; }
    public long ExpiresAt { get; init; }
    public bool BurnAfterRead { get; init; }
    public bool IsOutgoing { get; init; }

    public string? TextContent => Kind == ItemKinds.Text
        ? System.Text.Encoding.UTF8.GetString(RawContent)
        : null;
}

// HTTP Request / Response DTOs

public sealed record ApiErrorDetail
{
    [JsonPropertyName("code")]
    public string Code { get; init; } = string.Empty;

    [JsonPropertyName("message")]
    public string Message { get; init; } = string.Empty;
}

public sealed record ApiErrorEnvelope
{
    [JsonPropertyName("error")]
    public ApiErrorDetail? Error { get; init; }
}

public sealed record HealthResponse
{
    [JsonPropertyName("status")]
    public string Status { get; init; } = string.Empty;

    [JsonPropertyName("version")]
    public string Version { get; init; } = string.Empty;
}

public sealed record BootstrapRequest
{
    [JsonPropertyName("vault_id")]
    public string VaultId { get; init; } = string.Empty;

    [JsonPropertyName("device")]
    public BootstrapDevice Device { get; init; } = new();

    [JsonPropertyName("device_cert")]
    public DeviceCert DeviceCert { get; init; } = new();

    [JsonPropertyName("key_wrap")]
    public KeyWrap KeyWrap { get; init; } = new();
}

public sealed record BootstrapResponse
{
    [JsonPropertyName("vault_id")]
    public string VaultId { get; init; } = string.Empty;

    [JsonPropertyName("device_id")]
    public string DeviceId { get; init; } = string.Empty;

    [JsonPropertyName("current_epoch")]
    public int CurrentEpoch { get; init; }
}

public sealed record CreatePairingRequest
{
    [JsonPropertyName("ttl_seconds")]
    public int TtlSeconds { get; init; } = 300;
}

public sealed record CreatePairingResponse
{
    [JsonPropertyName("pair_code")]
    public string PairCode { get; init; } = string.Empty;

    [JsonPropertyName("vault_id")]
    public string VaultId { get; init; } = string.Empty;

    [JsonPropertyName("expires_at")]
    public long ExpiresAt { get; init; }
}

public sealed record RegisterDeviceRequest
{
    [JsonPropertyName("pair_code")]
    public string PairCode { get; init; } = string.Empty;

    [JsonPropertyName("device_id")]
    public string DeviceId { get; init; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; init; } = string.Empty;

    [JsonPropertyName("platform")]
    public string Platform { get; init; } = DevicePlatforms.Windows;

    [JsonPropertyName("sign_pub")]
    public string SignPub { get; init; } = string.Empty;

    [JsonPropertyName("kx_pub")]
    public string KxPub { get; init; } = string.Empty;

    [JsonPropertyName("issued_at")]
    public long IssuedAt { get; init; }

    [JsonPropertyName("signature")]
    public string Signature { get; init; } = string.Empty;
}

public sealed record RegisterDeviceResponse
{
    [JsonPropertyName("vault_id")]
    public string VaultId { get; init; } = string.Empty;

    [JsonPropertyName("device_id")]
    public string DeviceId { get; init; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; init; } = string.Empty;

    [JsonPropertyName("sas_code")]
    public string SasCode { get; init; } = string.Empty;
}

public sealed record DeviceStatusResponse
{
    [JsonPropertyName("vault_id")]
    public string VaultId { get; init; } = string.Empty;

    [JsonPropertyName("device_id")]
    public string DeviceId { get; init; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; init; } = string.Empty;

    [JsonPropertyName("current_epoch")]
    public int CurrentEpoch { get; init; }

    [JsonPropertyName("device_cert")]
    public DeviceCert? DeviceCert { get; init; }

    [JsonPropertyName("key_wraps")]
    public List<KeyWrap> KeyWraps { get; init; } = [];
}

public sealed record DeviceListResponse
{
    [JsonPropertyName("vault_id")]
    public string VaultId { get; init; } = string.Empty;

    [JsonPropertyName("current_epoch")]
    public int CurrentEpoch { get; init; }

    [JsonPropertyName("devices")]
    public List<DeviceInfo> Devices { get; init; } = [];
}

public sealed record ApproveDeviceRequest
{
    [JsonPropertyName("device_cert")]
    public DeviceCert DeviceCert { get; init; } = new();

    [JsonPropertyName("key_wrap")]
    public KeyWrap KeyWrap { get; init; } = new();
}

public sealed record ApproveDeviceResponse
{
    [JsonPropertyName("device_id")]
    public string DeviceId { get; init; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; init; } = string.Empty;

    [JsonPropertyName("current_epoch")]
    public int CurrentEpoch { get; init; }
}

public sealed record RevokeDeviceRequest
{
    [JsonPropertyName("revoke")]
    public RevokeStatement Revoke { get; init; } = new();

    [JsonPropertyName("key_wraps")]
    public List<KeyWrap> KeyWraps { get; init; } = [];
}

public sealed record RevokeDeviceResponse
{
    [JsonPropertyName("revoked_device_id")]
    public string RevokedDeviceId { get; init; } = string.Empty;

    [JsonPropertyName("current_epoch")]
    public int CurrentEpoch { get; init; }
}

public sealed record KeyWrapsResponse
{
    [JsonPropertyName("vault_id")]
    public string VaultId { get; init; } = string.Empty;

    [JsonPropertyName("current_epoch")]
    public int CurrentEpoch { get; init; }

    [JsonPropertyName("key_wraps")]
    public List<KeyWrap> KeyWraps { get; init; } = [];
}

public sealed record BlobUploadResponse
{
    [JsonPropertyName("blob_id")]
    public string BlobId { get; init; } = string.Empty;

    [JsonPropertyName("size")]
    public long Size { get; init; }

    [JsonPropertyName("sha256")]
    public string Sha256 { get; init; } = string.Empty;
}

public sealed record CreateItemResponse
{
    [JsonPropertyName("item_id")]
    public string ItemId { get; init; } = string.Empty;

    [JsonPropertyName("seq")]
    public long Seq { get; init; }

    [JsonPropertyName("created_at")]
    public long CreatedAt { get; init; }
}

public sealed record EventsResponse
{
    [JsonPropertyName("latest_seq")]
    public long LatestSeq { get; init; }

    [JsonPropertyName("events")]
    public List<SyncEvent> Events { get; init; } = [];
}

public sealed record DeleteItemResponse
{
    [JsonPropertyName("deleted")]
    public bool Deleted { get; init; }

    [JsonPropertyName("item_id")]
    public string ItemId { get; init; } = string.Empty;
}
