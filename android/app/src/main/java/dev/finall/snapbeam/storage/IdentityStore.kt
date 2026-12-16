package dev.finall.snapbeam.storage

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.finall.snapbeam.crypto.DeviceCertPayload
import dev.finall.snapbeam.crypto.SnapBeamCrypto
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.util.UUID
import java.util.concurrent.locks.ReentrantLock
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.concurrent.withLock

enum class CaptureMode(val wire: String, val label: String) {
    CAPSULE("CAPSULE", "悬浮胶囊"),
    AUTO("AUTO", "全自动"),
    MANUAL("MANUAL", "仅手动");

    companion object {
        fun fromString(value: String?): CaptureMode =
            entries.firstOrNull { it.wire.equals(value, ignoreCase = true) } ?: CAPSULE
    }
}

data class TrustedDeviceRecord(
    val deviceId: String,
    val name: String,
    val platform: String,
    val status: String,
    val signPubB64: String,
    val kxPubB64: String,
    val sasCode: String,
    val createdAt: Long,
    val deviceCert: DeviceCertPayload?,
)

data class SyncHistoryItem(
    val itemId: String,
    val seq: Long,
    val senderDeviceId: String,
    val senderName: String,
    val epoch: Int,
    val kind: String,
    val mime: String,
    val filename: String,
    val originApp: String,
    val route: String,
    val burnAfterRead: Boolean,
    val textContent: String,
    val localImageUri: String,
    val contentSha256: String,
    val createdAt: Long,
    val expiresAt: Long,
    val outgoing: Boolean,
    val burned: Boolean = false,
)

data class IdentityState(
    val deviceId: String,
    val deviceName: String,
    val signPubB64: String,
    val signPrivB64: String,
    val kxPubB64: String,
    val kxPrivB64: String,
    val vaultId: String = "",
    val vaultStatus: String = "none", // none | pending | active | revoked
    val currentEpoch: Int = 0,
    val lastSeq: Long = 0L,
    val pendingSasCode: String = "",
    val deviceCert: DeviceCertPayload? = null,
    val epochKeys: Map<Int, String> = emptyMap(),
    val trustedDevices: Map<String, TrustedDeviceRecord> = emptyMap(),
    val history: List<SyncHistoryItem> = emptyList(),
    val serverUrl: String = DEFAULT_SERVER_URL,
    val captureMode: CaptureMode = CaptureMode.CAPSULE,
    val ttlHours: Int = DEFAULT_TTL_HOURS,
    val autoSyncClipboard: Boolean = true,
    val rootEnhance: Boolean = false,
    val blacklistPackages: List<String> = DEFAULT_BLACKLIST_PACKAGES,
) {
    val isVaultJoined: Boolean get() = vaultId.isNotBlank() && vaultStatus == "active"
    val isPendingApproval: Boolean get() = vaultId.isNotBlank() && vaultStatus == "pending"

    fun currentEpochKeyBytes(): ByteArray? {
        val b64 = epochKeys[currentEpoch] ?: return null
        return runCatching { SnapBeamCrypto.b64Decode(b64) }.getOrNull()
    }

    fun epochKeyBytes(epoch: Int): ByteArray? {
        val b64 = epochKeys[epoch] ?: return null
        return runCatching { SnapBeamCrypto.b64Decode(b64) }.getOrNull()
    }

    fun signPrivBytes(): ByteArray = SnapBeamCrypto.b64Decode(signPrivB64)
    fun kxPrivBytes(): ByteArray = SnapBeamCrypto.b64Decode(kxPrivB64)

    companion object {
        const val DEFAULT_SERVER_URL = "http://127.0.0.1:8787"
        const val DEFAULT_TTL_HOURS = 24
        val DEFAULT_BLACKLIST_PACKAGES = listOf(
            "com.agilebits.onepassword",
            "com.onepassword.android",
            "com.x8bit.bitwarden",
            "keepass2android.keepass2android",
            "com.kunzisoft.keepass.free",
            "com.xiaomi.pass",
            "com.miui.tsmclient",
            "com.eg.android.AlipayGphone",
            "cmb.pb",
            "com.icbc",
            "com.chinamworld.main",
            "com.android.bankabc",
            "com.chinamworld.bocmbci",
            "com.unionpay",
            "com.google.android.apps.authenticator2",
            "com.authy.authy",
        )
    }
}

class IdentityStore(context: Context) {

    private val appContext = context.applicationContext
    private val identityFile = File(appContext.filesDir, FILE_NAME)
    private val lock = ReentrantLock()
    private val _state: MutableStateFlow<IdentityState>
    val stateFlow: StateFlow<IdentityState>

    init {
        val loaded = loadOrCreateLocked()
        _state = MutableStateFlow(loaded)
        stateFlow = _state.asStateFlow()
    }

    val current: IdentityState get() = _state.value

    fun update(transform: (IdentityState) -> IdentityState): IdentityState {
        return lock.withLock {
            val next = transform(_state.value)
            persistLocked(next)
            _state.value = next
            next
        }
    }

    fun addHistoryItem(item: SyncHistoryItem) {
        update { cur ->
            val deduped = cur.history.filterNot { it.itemId == item.itemId }
            cur.copy(history = (listOf(item) + deduped).take(MAX_HISTORY_ITEMS))
        }
    }

    fun markHistoryBurned(itemId: String) {
        update { cur ->
            cur.copy(
                history = cur.history.map {
                    if (it.itemId == itemId) it.copy(burned = true, textContent = if (it.burnAfterRead) "" else it.textContent) else it
                },
            )
        }
    }

    fun removeHistoryItem(itemId: String) {
        update { cur ->
            cur.copy(history = cur.history.filterNot { it.itemId == itemId })
        }
    }

    fun resetVaultKeepIdentity() {
        update { cur ->
            cur.copy(
                vaultId = "",
                vaultStatus = "none",
                currentEpoch = 0,
                lastSeq = 0L,
                pendingSasCode = "",
                deviceCert = null,
                epochKeys = emptyMap(),
                trustedDevices = emptyMap(),
            )
        }
    }

    fun regenerateKeysAndResetVault() {
        val ed = SnapBeamCrypto.generateEd25519KeyPair()
        val kx = SnapBeamCrypto.generateX25519KeyPair()
        update { cur ->
            cur.copy(
                deviceId = UUID.randomUUID().toString(),
                signPubB64 = ed.publicKeyB64,
                signPrivB64 = ed.privateKeyB64,
                kxPubB64 = kx.publicKeyB64,
                kxPrivB64 = kx.privateKeyB64,
                vaultId = "",
                vaultStatus = "none",
                currentEpoch = 0,
                lastSeq = 0L,
                pendingSasCode = "",
                deviceCert = null,
                epochKeys = emptyMap(),
                trustedDevices = emptyMap(),
            )
        }
    }

    private fun loadOrCreateLocked(): IdentityState {
        if (identityFile.isFile) {
            val decoded = runCatching { readAndDecryptFile(identityFile) }.getOrNull()
            if (decoded != null) {
                return decoded
            }
            // KeyStore invalidated after reinstall/backup or corrupted file: preserve backup & recover cleanly
            runCatching {
                val backup = File(appContext.filesDir, "$FILE_NAME.corrupt")
                identityFile.copyTo(backup, overwrite = true)
                identityFile.delete()
                deleteMasterKeyQuietly()
            }
        }
        val fresh = createFreshIdentity()
        persistLocked(fresh)
        return fresh
    }

    private fun createFreshIdentity(): IdentityState {
        val ed = SnapBeamCrypto.generateEd25519KeyPair()
        val kx = SnapBeamCrypto.generateX25519KeyPair()
        val model = Build.MODEL?.takeIf { it.isNotBlank() } ?: "Android"
        return IdentityState(
            deviceId = UUID.randomUUID().toString(),
            deviceName = model,
            signPubB64 = ed.publicKeyB64,
            signPrivB64 = ed.privateKeyB64,
            kxPubB64 = kx.publicKeyB64,
            kxPrivB64 = kx.privateKeyB64,
        )
    }

    private fun persistLocked(state: IdentityState) {
        val plainBytes = serializeState(state).toString().toByteArray(StandardCharsets.UTF_8)
        val envelope = encryptWithKeystoreOrFallback(plainBytes)
        val tmpFile = File(appContext.filesDir, "$FILE_NAME.tmp")
        tmpFile.writeText(envelope.toString(), StandardCharsets.UTF_8)
        if (!tmpFile.renameTo(identityFile)) {
            identityFile.writeText(envelope.toString(), StandardCharsets.UTF_8)
            tmpFile.delete()
        }
    }

    private fun encryptWithKeystoreOrFallback(plainBytes: ByteArray): JSONObject {
        val encrypted = runCatching {
            val key = getOrCreateMasterKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = cipher.iv
            val ct = cipher.doFinal(plainBytes)
            JSONObject().apply {
                put("version", 1)
                put("scheme", "keystore_aes_gcm")
                put("iv", SnapBeamCrypto.b64Encode(iv))
                put("ciphertext", SnapBeamCrypto.b64Encode(ct))
            }
        }.getOrNull()
        if (encrypted != null) return encrypted

        // Fallback if KeyStore is unavailable on a specific ROM/test harness
        return JSONObject().apply {
            put("version", 1)
            put("scheme", "plain_fallback")
            put("payload", SnapBeamCrypto.b64Encode(plainBytes))
        }
    }

    private fun readAndDecryptFile(file: File): IdentityState {
        val text = file.readText(StandardCharsets.UTF_8)
        val env = JSONObject(text)
        val plainBytes = when (env.optString("scheme")) {
            "keystore_aes_gcm" -> {
                val iv = SnapBeamCrypto.b64Decode(env.getString("iv"))
                val ct = SnapBeamCrypto.b64Decode(env.getString("ciphertext"))
                val key = getExistingMasterKey() ?: error("Missing KeyStore master key")
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                cipher.doFinal(ct)
            }
            "plain_fallback" -> SnapBeamCrypto.b64Decode(env.getString("payload"))
            else -> text.toByteArray(StandardCharsets.UTF_8)
        }
        return deserializeState(JSONObject(String(plainBytes, StandardCharsets.UTF_8)))
    }

    private fun getExistingMasterKey(): SecretKey? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return ks.getKey(KEYSTORE_ALIAS, null) as? SecretKey
    }

    private fun getOrCreateMasterKey(): SecretKey {
        getExistingMasterKey()?.let { return it }
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEYSTORE_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    private fun deleteMasterKeyQuietly() {
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(KEYSTORE_ALIAS)) {
                ks.deleteEntry(KEYSTORE_ALIAS)
            }
        }
    }

    private fun serializeState(s: IdentityState): JSONObject {
        return JSONObject().apply {
            put("device_id", s.deviceId)
            put("device_name", s.deviceName)
            put("sign_pub_b64", s.signPubB64)
            put("sign_priv_b64", s.signPrivB64)
            put("kx_pub_b64", s.kxPubB64)
            put("kx_priv_b64", s.kxPrivB64)
            put("vault_id", s.vaultId)
            put("vault_status", s.vaultStatus)
            put("current_epoch", s.currentEpoch)
            put("last_seq", s.lastSeq)
            put("pending_sas_code", s.pendingSasCode)
            if (s.deviceCert != null) {
                put("device_cert", serializeCert(s.deviceCert))
            }
            put(
                "epoch_keys",
                JSONObject().apply {
                    s.epochKeys.forEach { (k, v) -> put(k.toString(), v) }
                },
            )
            put(
                "trusted_devices",
                JSONArray().apply {
                    s.trustedDevices.values.forEach { d ->
                        put(
                            JSONObject().apply {
                                put("device_id", d.deviceId)
                                put("name", d.name)
                                put("platform", d.platform)
                                put("status", d.status)
                                put("sign_pub_b64", d.signPubB64)
                                put("kx_pub_b64", d.kxPubB64)
                                put("sas_code", d.sasCode)
                                put("created_at", d.createdAt)
                                if (d.deviceCert != null) {
                                    put("device_cert", serializeCert(d.deviceCert))
                                }
                            },
                        )
                    }
                },
            )
            put(
                "history",
                JSONArray().apply {
                    s.history.forEach { h ->
                        put(
                            JSONObject().apply {
                                put("item_id", h.itemId)
                                put("seq", h.seq)
                                put("sender_device_id", h.senderDeviceId)
                                put("sender_name", h.senderName)
                                put("epoch", h.epoch)
                                put("kind", h.kind)
                                put("mime", h.mime)
                                put("filename", h.filename)
                                put("origin_app", h.originApp)
                                put("route", h.route)
                                put("burn_after_read", h.burnAfterRead)
                                put("text_content", h.textContent)
                                put("local_image_uri", h.localImageUri)
                                put("content_sha256", h.contentSha256)
                                put("created_at", h.createdAt)
                                put("expires_at", h.expiresAt)
                                put("outgoing", h.outgoing)
                                put("burned", h.burned)
                            },
                        )
                    }
                },
            )
            put("server_url", s.serverUrl)
            put("capture_mode", s.captureMode.wire)
            put("ttl_hours", s.ttlHours)
            put("auto_sync_clipboard", s.autoSyncClipboard)
            put("root_enhance", s.rootEnhance)
            put("blacklist_packages", JSONArray(s.blacklistPackages))
        }
    }

    private fun deserializeState(obj: JSONObject): IdentityState {
        val epochKeysMap = mutableMapOf<Int, String>()
        obj.optJSONObject("epoch_keys")?.let { ek ->
            ek.keys().forEach { keyStr ->
                keyStr.toIntOrNull()?.let { epoch ->
                    epochKeysMap[epoch] = ek.getString(keyStr)
                }
            }
        }

        val devicesMap = mutableMapOf<String, TrustedDeviceRecord>()
        obj.optJSONArray("trusted_devices")?.let { arr ->
            for (i in 0 until arr.length()) {
                val d = arr.getJSONObject(i)
                val id = d.getString("device_id")
                devicesMap[id] = TrustedDeviceRecord(
                    deviceId = id,
                    name = d.optString("name", id),
                    platform = d.optString("platform", "unknown"),
                    status = d.optString("status", "active"),
                    signPubB64 = d.optString("sign_pub_b64", ""),
                    kxPubB64 = d.optString("kx_pub_b64", ""),
                    sasCode = d.optString("sas_code", ""),
                    createdAt = d.optLong("created_at", 0L),
                    deviceCert = d.optJSONObject("device_cert")?.let(::deserializeCert),
                )
            }
        }

        val historyList = mutableListOf<SyncHistoryItem>()
        obj.optJSONArray("history")?.let { arr ->
            for (i in 0 until arr.length()) {
                val h = arr.getJSONObject(i)
                historyList.add(
                    SyncHistoryItem(
                        itemId = h.getString("item_id"),
                        seq = h.optLong("seq", 0L),
                        senderDeviceId = h.optString("sender_device_id", ""),
                        senderName = h.optString("sender_name", ""),
                        epoch = h.optInt("epoch", 1),
                        kind = h.optString("kind", "text"),
                        mime = h.optString("mime", "text/plain; charset=utf-8"),
                        filename = h.optString("filename", ""),
                        originApp = h.optString("origin_app", ""),
                        route = h.optString("route", "clipboard"),
                        burnAfterRead = h.optBoolean("burn_after_read", false),
                        textContent = h.optString("text_content", ""),
                        localImageUri = h.optString("local_image_uri", ""),
                        contentSha256 = h.optString("content_sha256", ""),
                        createdAt = h.optLong("created_at", 0L),
                        expiresAt = h.optLong("expires_at", 0L),
                        outgoing = h.optBoolean("outgoing", false),
                        burned = h.optBoolean("burned", false),
                    ),
                )
            }
        }

        val blacklist = mutableListOf<String>()
        val blArr = obj.optJSONArray("blacklist_packages")
        if (blArr != null) {
            for (i in 0 until blArr.length()) {
                val pkg = blArr.optString(i).trim()
                if (pkg.isNotEmpty()) blacklist.add(pkg)
            }
        } else {
            blacklist.addAll(IdentityState.DEFAULT_BLACKLIST_PACKAGES)
        }

        return IdentityState(
            deviceId = obj.getString("device_id"),
            deviceName = obj.optString("device_name", Build.MODEL ?: "Android"),
            signPubB64 = obj.getString("sign_pub_b64"),
            signPrivB64 = obj.getString("sign_priv_b64"),
            kxPubB64 = obj.getString("kx_pub_b64"),
            kxPrivB64 = obj.getString("kx_priv_b64"),
            vaultId = obj.optString("vault_id", ""),
            vaultStatus = obj.optString("vault_status", "none"),
            currentEpoch = obj.optInt("current_epoch", 0),
            lastSeq = obj.optLong("last_seq", 0L),
            pendingSasCode = obj.optString("pending_sas_code", ""),
            deviceCert = obj.optJSONObject("device_cert")?.let(::deserializeCert),
            epochKeys = epochKeysMap,
            trustedDevices = devicesMap,
            history = historyList,
            serverUrl = obj.optString("server_url", IdentityState.DEFAULT_SERVER_URL),
            captureMode = CaptureMode.fromString(obj.optString("capture_mode", "CAPSULE")),
            ttlHours = obj.optInt("ttl_hours", IdentityState.DEFAULT_TTL_HOURS).coerceIn(1, 24 * 30),
            autoSyncClipboard = obj.optBoolean("auto_sync_clipboard", true),
            rootEnhance = obj.optBoolean("root_enhance", false),
            blacklistPackages = blacklist,
        )
    }

    private fun serializeCert(cert: DeviceCertPayload): JSONObject {
        return JSONObject().apply {
            put("vault_id", cert.vaultId)
            put("device_id", cert.deviceId)
            put("platform", cert.platform)
            put("sign_pub", cert.signPubB64)
            put("kx_pub", cert.kxPubB64)
            put("issuer_device_id", cert.issuerDeviceId)
            put("issued_at", cert.issuedAt)
            put("signature", cert.signature)
        }
    }

    private fun deserializeCert(obj: JSONObject): DeviceCertPayload {
        return DeviceCertPayload(
            vaultId = obj.getString("vault_id"),
            deviceId = obj.getString("device_id"),
            platform = obj.getString("platform"),
            signPubB64 = obj.getString("sign_pub"),
            kxPubB64 = obj.getString("kx_pub"),
            issuerDeviceId = obj.getString("issuer_device_id"),
            issuedAt = obj.getLong("issued_at"),
            signature = obj.getString("signature"),
        )
    }

    companion object {
        private const val FILE_NAME = "snapbeam_identity.json"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEYSTORE_ALIAS = "snapbeam_master_key_v1"
        private const val MAX_HISTORY_ITEMS = 100
    }
}
