package dev.finall.snapbeam.net

import dev.finall.snapbeam.crypto.DeviceCertPayload
import dev.finall.snapbeam.crypto.EncryptedItemBundle
import dev.finall.snapbeam.crypto.KeyWrapPayload
import dev.finall.snapbeam.crypto.RevokePayload
import dev.finall.snapbeam.crypto.SnapBeamCrypto
import dev.finall.snapbeam.storage.IdentityState
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.util.UUID
import java.util.concurrent.TimeUnit

class SnapBeamApiClient {

    val httpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(12, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .writeTimeout(60, TimeUnit.SECONDS)
        .pingInterval(25, TimeUnit.SECONDS)
        .build()

    private fun normalizeBaseUrl(rawUrl: String): String {
        return rawUrl.trim().trimEnd('/')
    }

    private fun toWsUrl(baseUrl: String): String {
        val clean = normalizeBaseUrl(baseUrl)
        return when {
            clean.startsWith("https://", ignoreCase = true) -> "wss://${clean.substring(8)}/v1/ws"
            clean.startsWith("http://", ignoreCase = true) -> "ws://${clean.substring(7)}/v1/ws"
            clean.startsWith("wss://", ignoreCase = true) || clean.startsWith("ws://", ignoreCase = true) -> "$clean/v1/ws"
            else -> "ws://$clean/v1/ws"
        }
    }

    fun healthz(serverUrl: String): HealthzResponse {
        val req = Request.Builder()
            .url("${normalizeBaseUrl(serverUrl)}/healthz")
            .get()
            .build()
        val obj = JSONObject(executeText(req))
        return HealthzResponse(
            status = obj.optString("status", ""),
            version = obj.optString("version", ""),
        )
    }

    fun bootstrapVault(
        serverUrl: String,
        identity: IdentityState,
        vaultId: String,
        deviceCert: DeviceCertPayload,
        keyWrap: KeyWrapPayload,
        bootstrapToken: String? = null,
    ): BootstrapResponse {
        val bodyObj = JSONObject().apply {
            put("vault_id", vaultId)
            put(
                "device",
                JSONObject().apply {
                    put("device_id", identity.deviceId)
                    put("name", identity.deviceName)
                    put("platform", "android")
                    put("sign_pub", identity.signPubB64)
                    put("kx_pub", identity.kxPubB64)
                },
            )
            put("device_cert", WireJson.deviceCertToJson(deviceCert))
            put("key_wrap", WireJson.keyWrapToJson(keyWrap))
        }
        val reqBuilder = Request.Builder()
            .url("${normalizeBaseUrl(serverUrl)}/v1/vaults/bootstrap")
            .post(bodyObj.toString().toRequestBody(JSON_MEDIA_TYPE))
        if (!bootstrapToken.isNullOrBlank()) {
            reqBuilder.header("X-SnapBeam-Bootstrap-Token", bootstrapToken.trim())
        }
        val obj = JSONObject(executeText(reqBuilder.build()))
        return BootstrapResponse(
            vaultId = obj.getString("vault_id"),
            deviceId = obj.getString("device_id"),
            currentEpoch = obj.getInt("current_epoch"),
        )
    }

    fun createPairing(identity: IdentityState, ttlSeconds: Int = 300): PairingResponse {
        val path = "/v1/vaults/${identity.vaultId}/pairings"
        val bodyBytes = JSONObject().put("ttl_seconds", ttlSeconds).toString().toByteArray(StandardCharsets.UTF_8)
        val req = signedRequest(identity, "POST", path, bodyBytes, JSON_MEDIA_TYPE)
        val obj = JSONObject(executeText(req))
        return PairingResponse(
            pairCode = obj.getString("pair_code"),
            vaultId = obj.getString("vault_id"),
            expiresAt = obj.getLong("expires_at"),
        )
    }

    fun registerDevice(
        serverUrl: String,
        identity: IdentityState,
        pairCode: String,
    ): RegisterResponse {
        val issuedAt = System.currentTimeMillis()
        val sig = SnapBeamCrypto.signRegister(
            mySignPrivRaw32 = identity.signPrivBytes(),
            pairCode = pairCode.trim(),
            deviceId = identity.deviceId,
            platform = "android",
            name = identity.deviceName,
            signPubB64 = identity.signPubB64,
            kxPubB64 = identity.kxPubB64,
            issuedAt = issuedAt,
        )
        val body = JSONObject().apply {
            put("pair_code", pairCode.trim())
            put("device_id", identity.deviceId)
            put("name", identity.deviceName)
            put("platform", "android")
            put("sign_pub", identity.signPubB64)
            put("kx_pub", identity.kxPubB64)
            put("issued_at", issuedAt)
            put("signature", sig)
        }
        val req = Request.Builder()
            .url("${normalizeBaseUrl(serverUrl)}/v1/devices/register")
            .post(body.toString().toRequestBody(JSON_MEDIA_TYPE))
            .build()
        val obj = JSONObject(executeText(req))
        return RegisterResponse(
            vaultId = obj.getString("vault_id"),
            deviceId = obj.getString("device_id"),
            status = obj.getString("status"),
            sasCode = obj.getString("sas_code"),
        )
    }

    fun getMeStatus(identity: IdentityState): MeStatusResponse {
        val req = signedRequest(identity, "GET", "/v1/devices/me/status", null, null)
        val obj = JSONObject(executeText(req))
        return MeStatusResponse(
            vaultId = obj.getString("vault_id"),
            deviceId = obj.getString("device_id"),
            status = obj.getString("status"),
            currentEpoch = obj.optInt("current_epoch", 0),
            deviceCert = WireJson.deviceCertFromJson(obj.optJSONObject("device_cert")),
            keyWraps = WireJson.keyWrapsFromArray(obj.optJSONArray("key_wraps")),
        )
    }

    fun listDevices(identity: IdentityState): DevicesListResponse {
        val req = signedRequest(identity, "GET", "/v1/devices", null, null)
        val obj = JSONObject(executeText(req))
        val arr = obj.optJSONArray("devices") ?: JSONArray()
        val devices = buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                add(WireJson.deviceFromJson(item))
            }
        }
        return DevicesListResponse(
            vaultId = obj.getString("vault_id"),
            currentEpoch = obj.getInt("current_epoch"),
            devices = devices,
        )
    }

    fun approveDevice(
        identity: IdentityState,
        targetDeviceId: String,
        deviceCert: DeviceCertPayload,
        keyWrap: KeyWrapPayload,
    ): ApproveResponse {
        val path = "/v1/devices/$targetDeviceId/approve"
        val body = JSONObject().apply {
            put("device_cert", WireJson.deviceCertToJson(deviceCert))
            put("key_wrap", WireJson.keyWrapToJson(keyWrap))
        }.toString().toByteArray(StandardCharsets.UTF_8)
        val req = signedRequest(identity, "POST", path, body, JSON_MEDIA_TYPE)
        val obj = JSONObject(executeText(req))
        return ApproveResponse(
            deviceId = obj.getString("device_id"),
            status = obj.getString("status"),
            currentEpoch = obj.getInt("current_epoch"),
        )
    }

    fun revokeDevice(
        identity: IdentityState,
        targetDeviceId: String,
        revoke: RevokePayload,
        keyWraps: List<KeyWrapPayload>,
    ): RevokeResponse {
        val path = "/v1/devices/$targetDeviceId/revoke"
        val body = JSONObject().apply {
            put(
                "revoke",
                JSONObject().apply {
                    put("vault_id", revoke.vaultId)
                    put("target_device_id", revoke.targetDeviceId)
                    put("new_epoch", revoke.newEpoch)
                    put("issuer_device_id", revoke.issuerDeviceId)
                    put("issued_at", revoke.issuedAt)
                    put("signature", revoke.signature)
                },
            )
            put(
                "key_wraps",
                JSONArray().apply {
                    keyWraps.forEach { put(WireJson.keyWrapToJson(it)) }
                },
            )
        }.toString().toByteArray(StandardCharsets.UTF_8)
        val req = signedRequest(identity, "POST", path, body, JSON_MEDIA_TYPE)
        val obj = JSONObject(executeText(req))
        return RevokeResponse(
            revokedDeviceId = obj.getString("revoked_device_id"),
            currentEpoch = obj.getInt("current_epoch"),
        )
    }

    fun getKeyWraps(identity: IdentityState, epoch: Int? = null): KeyWrapsResponse {
        val path = if (epoch != null) "/v1/keys/wraps?epoch=$epoch" else "/v1/keys/wraps"
        val req = signedRequest(identity, "GET", path, null, null)
        val obj = JSONObject(executeText(req))
        return KeyWrapsResponse(
            vaultId = obj.getString("vault_id"),
            currentEpoch = obj.getInt("current_epoch"),
            keyWraps = WireJson.keyWrapsFromArray(obj.optJSONArray("key_wraps")),
        )
    }

    fun uploadBlob(
        identity: IdentityState,
        blobId: String,
        ciphertext: ByteArray,
        expiresAt: Long,
    ): BlobPutResponse {
        val path = "/v1/blobs/$blobId"
        val req = signedRequest(
            identity = identity,
            method = "PUT",
            pathWithQuery = path,
            bodyBytes = ciphertext,
            mediaType = OCTET_STREAM_MEDIA_TYPE,
            extraHeaders = mapOf("X-SnapBeam-Expires-At" to expiresAt.toString()),
        )
        val obj = JSONObject(executeText(req))
        return BlobPutResponse(
            blobId = obj.getString("blob_id"),
            size = obj.getLong("size"),
            sha256 = obj.getString("sha256"),
        )
    }

    fun downloadBlob(identity: IdentityState, blobId: String): ByteArray {
        val path = "/v1/blobs/$blobId"
        val req = signedRequest(identity, "GET", path, null, null)
        return executeBytes(req)
    }

    fun postItem(identity: IdentityState, bundle: EncryptedItemBundle): PostItemResponse {
        val body = JSONObject().apply {
            put("item_id", bundle.itemId)
            put("vault_id", bundle.vaultId)
            put("sender_device_id", bundle.senderDeviceId)
            put("epoch", bundle.epoch)
            put("kind", bundle.kind)
            put("blob_id", bundle.blobId)
            put("blob_size", bundle.blobSize)
            put("inline_payload", bundle.inlinePayload)
            put("nonce", bundle.nonceB64)
            put("ciphertext_sha256", bundle.ciphertextSha256Hex)
            put("expires_at", bundle.expiresAt)
            put("burn_after_read", bundle.burnAfterRead)
            put("signature", bundle.signatureB64)
        }.toString().toByteArray(StandardCharsets.UTF_8)
        val req = signedRequest(identity, "POST", "/v1/items", body, JSON_MEDIA_TYPE)
        val obj = JSONObject(executeText(req))
        return PostItemResponse(
            itemId = obj.getString("item_id"),
            seq = obj.getLong("seq"),
            createdAt = obj.getLong("created_at"),
        )
    }

    fun getEvents(identity: IdentityState, afterSeq: Long, limit: Int = 100): EventsResponse {
        val path = "/v1/events?after=$afterSeq&limit=$limit"
        val req = signedRequest(identity, "GET", path, null, null)
        val obj = JSONObject(executeText(req))
        val arr = obj.optJSONArray("events") ?: JSONArray()
        val events = buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val ev = arr.optJSONObject(i) ?: continue
                add(WireJson.eventFromJson(ev))
            }
        }
        return EventsResponse(
            latestSeq = obj.optLong("latest_seq", afterSeq),
            events = events,
        )
    }

    fun deleteItem(identity: IdentityState, itemId: String) {
        val req = signedRequest(identity, "DELETE", "/v1/items/$itemId", null, null)
        executeText(req)
    }

    fun openWebSocket(identity: IdentityState, listener: WebSocketListener): WebSocket {
        val ts = System.currentTimeMillis()
        val nonce = UUID.randomUUID().toString()
        val sig = SnapBeamCrypto.signAuth(
            signPrivRaw32 = identity.signPrivBytes(),
            method = "GET",
            pathWithQueryOrWsPath = "/v1/ws",
            bodyBytes = null,
            timestampMs = ts,
            nonce = nonce,
        )
        val req = Request.Builder()
            .url(toWsUrl(identity.serverUrl))
            .header("X-SnapBeam-Device", identity.deviceId)
            .header("X-SnapBeam-Timestamp", ts.toString())
            .header("X-SnapBeam-Nonce", nonce)
            .header("X-SnapBeam-Signature", sig)
            .build()
        return httpClient.newWebSocket(req, listener)
    }

    private fun signedRequest(
        identity: IdentityState,
        method: String,
        pathWithQuery: String,
        bodyBytes: ByteArray?,
        mediaType: okhttp3.MediaType?,
        extraHeaders: Map<String, String> = emptyMap(),
    ): Request {
        val ts = System.currentTimeMillis()
        val nonce = UUID.randomUUID().toString()
        val sig = SnapBeamCrypto.signAuth(
            signPrivRaw32 = identity.signPrivBytes(),
            method = method,
            pathWithQueryOrWsPath = pathWithQuery,
            bodyBytes = bodyBytes,
            timestampMs = ts,
            nonce = nonce,
        )
        val builder = Request.Builder()
            .url("${normalizeBaseUrl(identity.serverUrl)}$pathWithQuery")
            .header("X-SnapBeam-Device", identity.deviceId)
            .header("X-SnapBeam-Timestamp", ts.toString())
            .header("X-SnapBeam-Nonce", nonce)
            .header("X-SnapBeam-Signature", sig)
        extraHeaders.forEach { (k, v) -> builder.header(k, v) }
        val requestBody = when {
            bodyBytes != null -> bodyBytes.toRequestBody(mediaType)
            method == "POST" || method == "PUT" -> ByteArray(0).toRequestBody(mediaType)
            else -> null
        }
        builder.method(method, requestBody)
        return builder.build()
    }

    private fun executeText(request: Request): String {
        return String(executeBytes(request), StandardCharsets.UTF_8)
    }

    private fun executeBytes(request: Request): ByteArray {
        httpClient.newCall(request).execute().use { resp ->
            val raw = resp.body?.bytes() ?: ByteArray(0)
            if (resp.isSuccessful) {
                return raw
            }
            val text = runCatching { String(raw, StandardCharsets.UTF_8) }.getOrDefault("")
            val errJson = runCatching { JSONObject(text).optJSONObject("error") }.getOrNull()
            val code = errJson?.optString("code")?.takeIf { it.isNotBlank() } ?: "http_${resp.code}"
            val msg = errJson?.optString("message")?.takeIf { it.isNotBlank() }
                ?: text.ifBlank { resp.message }
            throw ApiException(resp.code, code, msg)
        }
    }

    companion object {
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
        private val OCTET_STREAM_MEDIA_TYPE = "application/octet-stream".toMediaType()
    }
}
