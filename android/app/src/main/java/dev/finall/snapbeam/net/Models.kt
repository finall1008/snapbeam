package dev.finall.snapbeam.net

import dev.finall.snapbeam.crypto.DeviceCertPayload
import dev.finall.snapbeam.crypto.KeyWrapPayload
import dev.finall.snapbeam.storage.TrustedDeviceRecord
import org.json.JSONArray
import org.json.JSONObject

class ApiException(
    val statusCode: Int,
    val errorCode: String,
    override val message: String,
) : Exception("HTTP $statusCode [$errorCode]: $message")

data class HealthzResponse(
    val status: String,
    val version: String,
)

data class BootstrapResponse(
    val vaultId: String,
    val deviceId: String,
    val currentEpoch: Int,
)

data class PairingResponse(
    val pairCode: String,
    val vaultId: String,
    val expiresAt: Long,
)

data class RegisterResponse(
    val vaultId: String,
    val deviceId: String,
    val status: String,
    val sasCode: String,
)

data class MeStatusResponse(
    val vaultId: String,
    val deviceId: String,
    val status: String,
    val currentEpoch: Int,
    val deviceCert: DeviceCertPayload?,
    val keyWraps: List<KeyWrapPayload>,
)

data class DevicesListResponse(
    val vaultId: String,
    val currentEpoch: Int,
    val devices: List<TrustedDeviceRecord>,
)

data class ApproveResponse(
    val deviceId: String,
    val status: String,
    val currentEpoch: Int,
)

data class RevokeResponse(
    val revokedDeviceId: String,
    val currentEpoch: Int,
)

data class KeyWrapsResponse(
    val vaultId: String,
    val currentEpoch: Int,
    val keyWraps: List<KeyWrapPayload>,
)

data class BlobPutResponse(
    val blobId: String,
    val size: Long,
    val sha256: String,
)

data class PostItemResponse(
    val itemId: String,
    val seq: Long,
    val createdAt: Long,
)

data class SyncItemWire(
    val itemId: String,
    val vaultId: String,
    val senderDeviceId: String,
    val epoch: Int,
    val kind: String,
    val blobId: String,
    val blobSize: Long,
    val inlinePayload: String,
    val nonce: String,
    val ciphertextSha256: String,
    val expiresAt: Long,
    val burnAfterRead: Boolean,
    val signature: String,
    val seq: Long = 0L,
    val createdAt: Long = 0L,
)

data class ServerEvent(
    val seq: Long,
    val type: String,
    val vaultId: String,
    val createdAt: Long,
    val payload: JSONObject,
)

data class EventsResponse(
    val latestSeq: Long,
    val events: List<ServerEvent>,
)

enum class ConnectionState(val label: String) {
    DISCONNECTED("未连接"),
    CONNECTING("连接中"),
    CONNECTED("已实时连接"),
    PENDING_APPROVAL("等待批准"),
    REVOKED("已吊销"),
    ERROR("连接异常"),
}

internal object WireJson {
    fun deviceCertToJson(cert: DeviceCertPayload): JSONObject = JSONObject().apply {
        put("vault_id", cert.vaultId)
        put("device_id", cert.deviceId)
        put("platform", cert.platform)
        put("sign_pub", cert.signPubB64)
        put("kx_pub", cert.kxPubB64)
        put("issuer_device_id", cert.issuerDeviceId)
        put("issued_at", cert.issuedAt)
        put("signature", cert.signature)
    }

    fun deviceCertFromJson(obj: JSONObject?): DeviceCertPayload? {
        if (obj == null || obj.length() == 0) return null
        val vaultId = obj.optString("vault_id", "")
        val deviceId = obj.optString("device_id", "")
        if (vaultId.isBlank() || deviceId.isBlank()) return null
        return DeviceCertPayload(
            vaultId = vaultId,
            deviceId = deviceId,
            platform = obj.optString("platform", ""),
            signPubB64 = obj.optString("sign_pub", ""),
            kxPubB64 = obj.optString("kx_pub", ""),
            issuerDeviceId = obj.optString("issuer_device_id", ""),
            issuedAt = obj.optLong("issued_at", 0L),
            signature = obj.optString("signature", ""),
        )
    }

    fun keyWrapToJson(wrap: KeyWrapPayload): JSONObject = JSONObject().apply {
        put("vault_id", wrap.vaultId)
        put("epoch", wrap.epoch)
        put("sender_device_id", wrap.senderDeviceId)
        put("target_device_id", wrap.targetDeviceId)
        put("eph_pub", wrap.ephPub)
        put("nonce", wrap.nonce)
        put("ciphertext", wrap.ciphertext)
        put("signature", wrap.signature)
    }

    fun keyWrapFromJson(obj: JSONObject): KeyWrapPayload = KeyWrapPayload(
        vaultId = obj.getString("vault_id"),
        epoch = obj.getInt("epoch"),
        senderDeviceId = obj.getString("sender_device_id"),
        targetDeviceId = obj.getString("target_device_id"),
        ephPub = obj.getString("eph_pub"),
        nonce = obj.getString("nonce"),
        ciphertext = obj.getString("ciphertext"),
        signature = obj.getString("signature"),
    )

    fun keyWrapsFromArray(arr: JSONArray?): List<KeyWrapPayload> {
        if (arr == null) return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                add(keyWrapFromJson(obj))
            }
        }
    }

    fun syncItemFromJson(obj: JSONObject): SyncItemWire = SyncItemWire(
        itemId = obj.getString("item_id"),
        vaultId = obj.optString("vault_id", ""),
        senderDeviceId = obj.getString("sender_device_id"),
        epoch = obj.getInt("epoch"),
        kind = obj.getString("kind"),
        blobId = obj.optString("blob_id", ""),
        blobSize = obj.optLong("blob_size", 0L),
        inlinePayload = obj.optString("inline_payload", ""),
        nonce = obj.getString("nonce"),
        ciphertextSha256 = obj.getString("ciphertext_sha256"),
        expiresAt = obj.getLong("expires_at"),
        burnAfterRead = obj.optBoolean("burn_after_read", false),
        signature = obj.getString("signature"),
        seq = obj.optLong("seq", 0L),
        createdAt = obj.optLong("created_at", 0L),
    )

    fun deviceFromJson(obj: JSONObject): TrustedDeviceRecord = TrustedDeviceRecord(
        deviceId = obj.getString("device_id"),
        name = obj.optString("name", ""),
        platform = obj.optString("platform", ""),
        status = obj.optString("status", "pending"),
        signPubB64 = obj.optString("sign_pub", ""),
        kxPubB64 = obj.optString("kx_pub", ""),
        sasCode = obj.optString("sas_code", ""),
        createdAt = obj.optLong("created_at", 0L),
        deviceCert = deviceCertFromJson(obj.optJSONObject("device_cert")),
    )

    fun eventFromJson(obj: JSONObject): ServerEvent = ServerEvent(
        seq = obj.getLong("seq"),
        type = obj.getString("type"),
        vaultId = obj.optString("vault_id", ""),
        createdAt = obj.optLong("created_at", 0L),
        payload = obj.optJSONObject("payload") ?: JSONObject(),
    )
}
