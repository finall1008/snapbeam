package dev.finall.snapbeam.net

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Environment
import android.provider.MediaStore
import android.util.Log
import dev.finall.snapbeam.crypto.ItemMeta
import dev.finall.snapbeam.crypto.KeyWrapPayload
import dev.finall.snapbeam.crypto.SnapBeamCrypto
import dev.finall.snapbeam.storage.IdentityState
import dev.finall.snapbeam.storage.IdentityStore
import dev.finall.snapbeam.storage.SyncHistoryItem
import dev.finall.snapbeam.storage.TrustedDeviceRecord
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

interface SyncEventSink {
    fun onRemoteTextReceived(item: SyncHistoryItem, text: String)
    fun onRemoteImageReceived(item: SyncHistoryItem, imageUri: Uri?)
    fun onImageSaveAntiLoopPrepare(contentSha256: String)
    fun onDevicePendingNotification(deviceName: String, sasCode: String)
    fun onVaultRevoked()
}

class SyncEngine(
    private val context: Context,
    private val store: IdentityStore,
    private val api: SnapBeamApiClient = SnapBeamApiClient(),
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val syncMutex = Mutex()
    private val catchUpMutex = Mutex()
    private val wsLock = Any()

    private val _connectionState = MutableStateFlow(ConnectionState.DISCONNECTED)
    val connectionState: StateFlow<ConnectionState> = _connectionState.asStateFlow()

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError.asStateFlow()

    private val _activeDevices = MutableStateFlow<List<TrustedDeviceRecord>>(emptyList())
    val activeDevices: StateFlow<List<TrustedDeviceRecord>> = _activeDevices.asStateFlow()

    private val seenItemIds = ConcurrentHashMap.newKeySet<String>()

    @Volatile
    var eventSink: SyncEventSink? = null

    private var connectionLoopJob: Job? = null
    private var activeWebSocket: WebSocket? = null

    init {
        _activeDevices.value = store.current.trustedDevices.values.toList()
        store.current.history.forEach { seenItemIds.add(it.itemId) }
    }

    fun startRealtimeSync() {
        if (connectionLoopJob?.isActive == true) return
        connectionLoopJob = scope.launch {
            var backoffMs = INITIAL_BACKOFF_MS
            while (isActive) {
                val cur = store.current
                if (cur.vaultId.isBlank() || cur.vaultStatus == "none") {
                    _connectionState.value = ConnectionState.DISCONNECTED
                    delay(2000)
                    continue
                }
                if (cur.vaultStatus == "revoked") {
                    _connectionState.value = ConnectionState.REVOKED
                    delay(5000)
                    continue
                }
                if (cur.vaultStatus == "pending") {
                    _connectionState.value = ConnectionState.PENDING_APPROVAL
                    val becameActive = runCatching { checkPendingApprovalOnce() }.getOrElse {
                        _lastError.value = it.message
                        false
                    }
                    delay(if (becameActive) 300 else 2500)
                    continue
                }

                // Active device: catch up devices, key wraps, events, then hold WS open
                _connectionState.value = ConnectionState.CONNECTING
                val connectedCleanly = runCatching {
                    syncDevicesAndKeys()
                    catchUpEvents()
                    connectWebSocketAndWait()
                    true
                }.getOrElse { err ->
                    if (err is CancellationException) throw err
                    if (err is ApiException && err.errorCode == "device_revoked") {
                        handleSelfRevoked()
                        false
                    } else {
                        Log.w(TAG, "Realtime sync cycle error: ${err.message}")
                        _lastError.value = err.message
                        _connectionState.value = ConnectionState.ERROR
                        false
                    }
                }
                backoffMs = if (connectedCleanly) {
                    INITIAL_BACKOFF_MS
                } else {
                    (backoffMs * 2).coerceAtMost(MAX_BACKOFF_MS)
                }
                delay(backoffMs)
            }
        }
    }

    fun stopRealtimeSync() {
        connectionLoopJob?.cancel()
        connectionLoopJob = null
        synchronized(wsLock) {
            activeWebSocket?.close(1000, "Service stopped")
            activeWebSocket = null
        }
        _connectionState.value = ConnectionState.DISCONNECTED
    }

    fun reconnectNow() {
        synchronized(wsLock) {
            activeWebSocket?.cancel()
            activeWebSocket = null
        }
        if (connectionLoopJob?.isActive != true) {
            startRealtimeSync()
        }
    }

    suspend fun testHealth(serverUrl: String): HealthzResponse = withContext(Dispatchers.IO) {
        api.healthz(serverUrl)
    }

    suspend fun bootstrapNewVault(bootstrapToken: String? = null): IdentityState = withContext(Dispatchers.IO) {
        val state = store.current
        val vaultId = UUID.randomUUID().toString()
        val epoch = 1
        val epochKey = SnapBeamCrypto.randomBytes(32)
        val issuedAt = System.currentTimeMillis()
        val cert = SnapBeamCrypto.signDeviceCert(
            issuerSignPrivRaw32 = state.signPrivBytes(),
            vaultId = vaultId,
            deviceId = state.deviceId,
            platform = "android",
            signPubB64 = state.signPubB64,
            kxPubB64 = state.kxPubB64,
            issuerDeviceId = state.deviceId,
            issuedAt = issuedAt,
        )
        val wrap = SnapBeamCrypto.wrapEpochKey(
            epochKey32 = epochKey,
            vaultId = vaultId,
            epoch = epoch,
            senderDeviceId = state.deviceId,
            senderSignPrivRaw32 = state.signPrivBytes(),
            targetDeviceId = state.deviceId,
            targetKxPubRaw32 = SnapBeamCrypto.b64Decode(state.kxPubB64),
        )
        val resp = api.bootstrapVault(
            serverUrl = state.serverUrl,
            identity = state,
            vaultId = vaultId,
            deviceCert = cert,
            keyWrap = wrap,
            bootstrapToken = bootstrapToken,
        )
        val selfRecord = TrustedDeviceRecord(
            deviceId = state.deviceId,
            name = state.deviceName,
            platform = "android",
            status = "active",
            signPubB64 = state.signPubB64,
            kxPubB64 = state.kxPubB64,
            sasCode = SnapBeamCrypto.computeSasCode(resp.vaultId, state.deviceId, state.signPubB64, state.kxPubB64),
            createdAt = issuedAt,
            deviceCert = cert,
        )
        val updated = store.update { cur ->
            cur.copy(
                vaultId = resp.vaultId,
                vaultStatus = "active",
                currentEpoch = resp.currentEpoch,
                lastSeq = 0L,
                pendingSasCode = "",
                deviceCert = cert,
                epochKeys = mapOf(resp.currentEpoch to SnapBeamCrypto.b64Encode(epochKey)),
                trustedDevices = mapOf(state.deviceId to selfRecord),
            )
        }
        _activeDevices.value = updated.trustedDevices.values.toList()
        _lastError.value = null
        reconnectNow()
        updated
    }

    suspend fun createPairingCode(ttlSeconds: Int = 300): PairingResponse = withContext(Dispatchers.IO) {
        api.createPairing(store.current, ttlSeconds)
    }

    suspend fun joinVaultWithPairCode(serverUrl: String, pairCode: String): RegisterResponse = withContext(Dispatchers.IO) {
        val cleanUrl = serverUrl.trim().trimEnd('/')
        val current = store.update { it.copy(serverUrl = cleanUrl) }
        val resp = api.registerDevice(cleanUrl, current, pairCode)
        val expectedSas = SnapBeamCrypto.computeSasCode(
            vaultId = resp.vaultId,
            deviceId = current.deviceId,
            signPubB64 = current.signPubB64,
            kxPubB64 = current.kxPubB64,
        )
        require(expectedSas == resp.sasCode) {
            "服务端返回 SAS 码不匹配（预期 $expectedSas，收到 ${resp.sasCode}）"
        }
        store.update { cur ->
            cur.copy(
                vaultId = resp.vaultId,
                vaultStatus = resp.status,
                pendingSasCode = resp.sasCode,
                currentEpoch = 0,
                lastSeq = 0L,
                deviceCert = null,
                epochKeys = emptyMap(),
                trustedDevices = emptyMap(),
            )
        }
        _lastError.value = null
        reconnectNow()
        resp
    }

    suspend fun checkPendingApprovalOnce(): Boolean = withContext(Dispatchers.IO) {
        val state = store.current
        if (state.vaultId.isBlank()) return@withContext false
        val me = api.getMeStatus(state)
        when (me.status) {
            "active" -> {
                store.update { cur ->
                    cur.copy(
                        vaultStatus = "active",
                        currentEpoch = me.currentEpoch,
                        deviceCert = me.deviceCert ?: cur.deviceCert,
                        pendingSasCode = "",
                    )
                }
                syncDevicesAndKeys(initialWraps = me.keyWraps)
                catchUpEvents()
                true
            }
            "revoked" -> {
                handleSelfRevoked()
                false
            }
            else -> false
        }
    }

    suspend fun refreshDevices(): List<TrustedDeviceRecord> = withContext(Dispatchers.IO) {
        syncDevicesAndKeys()
        _activeDevices.value
    }

    suspend fun approveDevice(targetDevice: TrustedDeviceRecord): ApproveResponse = withContext(Dispatchers.IO) {
        syncDevicesAndKeys()
        val state = store.current
        val epoch = state.currentEpoch.coerceAtLeast(1)
        val epochKey = state.epochKeyBytes(epoch)
            ?: error("缺少当前 Epoch($epoch) 密钥，无法为新设备封装密钥")

        val expectedSas = SnapBeamCrypto.computeSasCode(
            vaultId = state.vaultId,
            deviceId = targetDevice.deviceId,
            signPubB64 = targetDevice.signPubB64,
            kxPubB64 = targetDevice.kxPubB64,
        )
        require(targetDevice.sasCode.isBlank() || targetDevice.sasCode == expectedSas) {
            "待审批设备 SAS 码校验失败"
        }

        val cert = SnapBeamCrypto.signDeviceCert(
            issuerSignPrivRaw32 = state.signPrivBytes(),
            vaultId = state.vaultId,
            deviceId = targetDevice.deviceId,
            platform = targetDevice.platform,
            signPubB64 = targetDevice.signPubB64,
            kxPubB64 = targetDevice.kxPubB64,
            issuerDeviceId = state.deviceId,
            issuedAt = System.currentTimeMillis(),
        )
        val wrap = SnapBeamCrypto.wrapEpochKey(
            epochKey32 = epochKey,
            vaultId = state.vaultId,
            epoch = epoch,
            senderDeviceId = state.deviceId,
            senderSignPrivRaw32 = state.signPrivBytes(),
            targetDeviceId = targetDevice.deviceId,
            targetKxPubRaw32 = SnapBeamCrypto.b64Decode(targetDevice.kxPubB64),
        )
        val resp = api.approveDevice(state, targetDevice.deviceId, cert, wrap)
        syncDevicesAndKeys()
        resp
    }

    suspend fun revokeDevice(targetDeviceId: String): RevokeResponse = withContext(Dispatchers.IO) {
        val devResp = api.listDevices(store.current)
        val state = store.current
        require(targetDeviceId != state.deviceId) { "不能吊销当前本机设备" }

        val newEpoch = devResp.currentEpoch + 1
        val newEpochKey = SnapBeamCrypto.randomBytes(32)
        val remainingActive = devResp.devices.filter {
            it.status == "active" && it.deviceId != targetDeviceId
        }
        require(remainingActive.any { it.deviceId == state.deviceId }) {
            "当前设备不在有效 active 列表中"
        }

        val revoke = SnapBeamCrypto.signRevoke(
            issuerSignPrivRaw32 = state.signPrivBytes(),
            vaultId = state.vaultId,
            targetDeviceId = targetDeviceId,
            newEpoch = newEpoch,
            issuerDeviceId = state.deviceId,
            issuedAt = System.currentTimeMillis(),
        )

        val wraps = remainingActive.map { target ->
            SnapBeamCrypto.wrapEpochKey(
                epochKey32 = newEpochKey,
                vaultId = state.vaultId,
                epoch = newEpoch,
                senderDeviceId = state.deviceId,
                senderSignPrivRaw32 = state.signPrivBytes(),
                targetDeviceId = target.deviceId,
                targetKxPubRaw32 = SnapBeamCrypto.b64Decode(target.kxPubB64),
            )
        }

        val resp = api.revokeDevice(state, targetDeviceId, revoke, wraps)
        store.update { cur ->
            cur.copy(
                currentEpoch = resp.currentEpoch,
                epochKeys = cur.epochKeys + (resp.currentEpoch to SnapBeamCrypto.b64Encode(newEpochKey)),
            )
        }
        syncDevicesAndKeys()
        resp
    }

    suspend fun sendText(
        text: String,
        originApp: String = "",
        route: String = "clipboard",
        burnAfterRead: Boolean = false,
        ttlHoursOverride: Int? = null,
    ): SyncHistoryItem = withContext(Dispatchers.IO) {
        val rawBytes = text.toByteArray(StandardCharsets.UTF_8)
        sendPayload(
            kind = "text",
            mime = "text/plain; charset=utf-8",
            filename = "",
            originApp = originApp,
            route = route,
            burnAfterRead = burnAfterRead,
            rawBytes = rawBytes,
            textPreview = text,
            localImageUri = "",
            ttlHoursOverride = ttlHoursOverride,
        )
    }

    suspend fun sendImage(
        imageBytes: ByteArray,
        mime: String = "image/png",
        filename: String = "screenshot.png",
        originApp: String = "",
        route: String = "inbox",
        burnAfterRead: Boolean = false,
        localImageUri: String = "",
        ttlHoursOverride: Int? = null,
    ): SyncHistoryItem = withContext(Dispatchers.IO) {
        sendPayload(
            kind = "image",
            mime = mime,
            filename = filename,
            originApp = originApp,
            route = route,
            burnAfterRead = burnAfterRead,
            rawBytes = imageBytes,
            textPreview = "",
            localImageUri = localImageUri,
            ttlHoursOverride = ttlHoursOverride,
        )
    }

    suspend fun deleteItemRemote(itemId: String) = withContext(Dispatchers.IO) {
        val state = store.current
        if (state.isVaultJoined) {
            runCatching { api.deleteItem(state, itemId) }
        }
        store.removeHistoryItem(itemId)
    }

    private suspend fun sendPayload(
        kind: String,
        mime: String,
        filename: String,
        originApp: String,
        route: String,
        burnAfterRead: Boolean,
        rawBytes: ByteArray,
        textPreview: String,
        localImageUri: String,
        ttlHoursOverride: Int?,
    ): SyncHistoryItem {
        val state = store.current
        require(state.isVaultJoined) { "尚未加入或初始化加密空间" }
        var epoch = state.currentEpoch
        var epochKey = state.epochKeyBytes(epoch)
        if (epochKey == null) {
            syncDevicesAndKeys()
            val refreshed = store.current
            epoch = refreshed.currentEpoch
            epochKey = refreshed.epochKeyBytes(epoch)
                ?: error("缺少当前 Epoch($epoch) 密钥")
        }

        val itemId = UUID.randomUUID().toString()
        val blobIdCandidate = UUID.randomUUID().toString()
        val now = System.currentTimeMillis()
        val ttlHours = (ttlHoursOverride ?: state.ttlHours).coerceIn(1, 24 * 30)
        val expiresAt = now + ttlHours * 3_600_000L
        val contentSha = SnapBeamCrypto.sha256Hex(rawBytes)
        val meta = ItemMeta(
            mime = mime,
            filename = filename,
            originApp = originApp,
            contentSha256 = contentSha,
            route = route,
            burnAfterRead = burnAfterRead,
        )
        val bundle = SnapBeamCrypto.encryptItem(
            epochKey32 = epochKey,
            vaultId = state.vaultId,
            itemId = itemId,
            senderDeviceId = state.deviceId,
            senderSignPrivRaw32 = state.signPrivBytes(),
            epoch = epoch,
            kind = kind,
            meta = meta,
            rawContent = rawBytes,
            expiresAt = expiresAt,
            blobIdIfLarge = blobIdCandidate,
        )

        if (bundle.blobId.isNotEmpty()) {
            api.uploadBlob(state, bundle.blobId, bundle.ciphertextBytes, expiresAt)
        }
        val resp = api.postItem(state, bundle)
        seenItemIds.add(itemId)
        val historyItem = SyncHistoryItem(
            itemId = itemId,
            seq = resp.seq,
            senderDeviceId = state.deviceId,
            senderName = state.deviceName,
            epoch = epoch,
            kind = kind,
            mime = mime,
            filename = filename,
            originApp = originApp,
            route = route,
            burnAfterRead = burnAfterRead,
            textContent = textPreview,
            localImageUri = localImageUri,
            contentSha256 = contentSha,
            createdAt = resp.createdAt,
            expiresAt = expiresAt,
            outgoing = true,
            burned = false,
        )
        store.addHistoryItem(historyItem)
        _lastError.value = null
        return historyItem
    }

    private suspend fun syncDevicesAndKeys(initialWraps: List<KeyWrapPayload>? = null) {
        syncMutex.withLock {
            val state = store.current
            if (state.vaultId.isBlank() || state.vaultStatus != "active") return
            val devResp = api.listDevices(state)
            val deviceMap = linkedMapOf<String, TrustedDeviceRecord>()
            devResp.devices.forEach { d ->
                // Preserve local device_cert if server omits self cert; otherwise validate cert signature against known/listed issuer
                deviceMap[d.deviceId] = d
            }
            // Verify DeviceCert signatures against listed issuers
            for (d in devResp.devices) {
                val cert = d.deviceCert ?: continue
                val issuer = deviceMap[cert.issuerDeviceId]
                if (issuer != null && issuer.signPubB64.isNotBlank()) {
                    val ok = SnapBeamCrypto.verifyDeviceCert(cert, issuer.signPubB64)
                    if (!ok) {
                        Log.w(TAG, "Invalid DeviceCert signature for ${d.deviceId}")
                    }
                }
            }

            val updatedEpochKeys = state.epochKeys.toMutableMap()
            val wraps = initialWraps ?: api.getKeyWraps(state).keyWraps
            for (wrap in wraps) {
                if (wrap.targetDeviceId != state.deviceId) continue
                if (updatedEpochKeys.containsKey(wrap.epoch)) continue
                val sender = deviceMap[wrap.senderDeviceId]
                val senderSignPub = sender?.signPubB64
                    ?: if (wrap.senderDeviceId == state.deviceId) state.signPubB64 else continue
                runCatching {
                    val keyBytes = SnapBeamCrypto.unwrapEpochKey(wrap, state.kxPrivBytes(), senderSignPub)
                    updatedEpochKeys[wrap.epoch] = SnapBeamCrypto.b64Encode(keyBytes)
                }.onFailure {
                    Log.w(TAG, "Failed to unwrap epoch ${wrap.epoch} from ${wrap.senderDeviceId}: ${it.message}")
                }
            }

            store.update { cur ->
                cur.copy(
                    currentEpoch = devResp.currentEpoch,
                    epochKeys = updatedEpochKeys,
                    trustedDevices = deviceMap,
                    deviceCert = deviceMap[cur.deviceId]?.deviceCert ?: cur.deviceCert,
                )
            }
            _activeDevices.value = devResp.devices
        }
    }

    private suspend fun catchUpEvents() = catchUpMutex.withLock {
        var afterSeq = store.current.lastSeq
        while (true) {
            val resp = api.getEvents(store.current, afterSeq, limit = 100)
            for (ev in resp.events) {
                processServerEvent(ev)
                if (ev.seq > afterSeq) afterSeq = ev.seq
            }
            if (resp.latestSeq > afterSeq && resp.events.isEmpty()) {
                afterSeq = resp.latestSeq
            }
            store.update { cur ->
                if (afterSeq > cur.lastSeq) cur.copy(lastSeq = afterSeq) else cur
            }
            if (resp.events.size < 100) break
        }
    }

    private suspend fun connectWebSocketAndWait() {
        val state = store.current
        val closedSignal = CompletableDeferredFlag()
        val listener = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                _connectionState.value = ConnectionState.CONNECTED
                _lastError.value = null
                scope.launch {
                    runCatching { catchUpEvents() }
                }
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                scope.launch {
                    runCatching {
                        val ev = WireJson.eventFromJson(JSONObject(text))
                        processServerEvent(ev)
                        var hasGap = false
                        store.update { cur ->
                            when {
                                ev.seq == cur.lastSeq + 1L -> cur.copy(lastSeq = ev.seq)
                                ev.seq > cur.lastSeq + 1L -> {
                                    hasGap = true
                                    cur
                                }
                                else -> cur
                            }
                        }
                        if (hasGap) catchUpEvents()
                    }.onFailure {
                        Log.w(TAG, "WS message parse/handle error: ${it.message}")
                    }
                }
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                webSocket.close(1000, null)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                _connectionState.value = ConnectionState.DISCONNECTED
                closedSignal.complete()
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                _lastError.value = t.message ?: "WebSocket disconnected"
                _connectionState.value = ConnectionState.ERROR
                closedSignal.complete()
            }
        }
        val ws = api.openWebSocket(state, listener)
        synchronized(wsLock) {
            activeWebSocket?.cancel()
            activeWebSocket = ws
        }
        try {
            closedSignal.await()
        } finally {
            synchronized(wsLock) {
                if (activeWebSocket === ws) activeWebSocket = null
            }
        }
    }

    private suspend fun processServerEvent(ev: ServerEvent) {
        when (ev.type) {
            "item_created" -> handleItemCreatedEvent(ev)
            "item_deleted" -> {
                val itemId = ev.payload.optString("item_id", "")
                if (itemId.isNotBlank()) {
                    store.markHistoryBurned(itemId)
                }
            }
            "device_pending" -> {
                val devName = ev.payload.optString("name", "新设备")
                val sasCode = ev.payload.optString("sas_code", "")
                syncDevicesAndKeys()
                if (sasCode.isNotBlank()) {
                    eventSink?.onDevicePendingNotification(devName, sasCode)
                }
            }
            "device_approved", "epoch_rotated" -> {
                syncDevicesAndKeys()
            }
            "device_revoked" -> {
                val revokedId = ev.payload.optString("device_id", ev.payload.optString("target_device_id", ""))
                if (revokedId == store.current.deviceId) {
                    handleSelfRevoked()
                } else {
                    syncDevicesAndKeys()
                }
            }
        }
    }

    private suspend fun handleItemCreatedEvent(ev: ServerEvent) {
        val wire = WireJson.syncItemFromJson(ev.payload)
        if (!seenItemIds.add(wire.itemId)) return
        val cur = store.current
        if (wire.senderDeviceId == cur.deviceId) return

        var sender = cur.trustedDevices[wire.senderDeviceId]
        var epochKey = cur.epochKeyBytes(wire.epoch)
        if (sender == null || epochKey == null) {
            syncDevicesAndKeys()
            val refreshed = store.current
            sender = refreshed.trustedDevices[wire.senderDeviceId]
            epochKey = refreshed.epochKeyBytes(wire.epoch)
        }
        if (sender == null || sender.status != "active") {
            Log.w(TAG, "Ignoring item ${wire.itemId} from untrusted/inactive sender ${wire.senderDeviceId}")
            return
        }
        if (epochKey == null) {
            Log.w(TAG, "Missing epoch key ${wire.epoch} for item ${wire.itemId}")
            return
        }

        val ctBytes = if (wire.inlinePayload.isNotEmpty()) {
            SnapBeamCrypto.b64Decode(wire.inlinePayload)
        } else if (wire.blobId.isNotEmpty()) {
            api.downloadBlob(store.current, wire.blobId)
        } else {
            return
        }

        val decrypted = SnapBeamCrypto.decryptItem(
            epochKey32 = epochKey,
            vaultId = wire.vaultId.ifBlank { cur.vaultId },
            itemId = wire.itemId,
            senderDeviceId = wire.senderDeviceId,
            senderSignPubB64 = sender.signPubB64,
            epoch = wire.epoch,
            kind = wire.kind,
            blobId = wire.blobId,
            nonceB64 = wire.nonce,
            ciphertextBytes = ctBytes,
            ciphertextSha256Hex = wire.ciphertextSha256,
            expiresAt = wire.expiresAt,
            burnAfterRead = wire.burnAfterRead,
            signatureB64 = wire.signature,
        )

        var textContent = ""
        var savedUriStr = ""
        var savedUri: Uri? = null
        if (wire.kind == "text") {
            textContent = String(decrypted.rawContent, StandardCharsets.UTF_8)
        } else if (wire.kind == "image") {
            eventSink?.onImageSaveAntiLoopPrepare(decrypted.meta.contentSha256)
            savedUri = saveImageToPictures(
                bytes = decrypted.rawContent,
                mime = decrypted.meta.mime,
                filename = decrypted.meta.filename.ifBlank { "SnapBeam_${wire.itemId.take(8)}.png" },
            )
            savedUriStr = savedUri?.toString().orEmpty()
        }

        val historyItem = SyncHistoryItem(
            itemId = wire.itemId,
            seq = ev.seq,
            senderDeviceId = wire.senderDeviceId,
            senderName = sender.name.ifBlank { wire.senderDeviceId.take(8) },
            epoch = wire.epoch,
            kind = wire.kind,
            mime = decrypted.meta.mime,
            filename = decrypted.meta.filename,
            originApp = decrypted.meta.originApp,
            route = decrypted.meta.route,
            burnAfterRead = wire.burnAfterRead || decrypted.meta.burnAfterRead,
            textContent = textContent,
            localImageUri = savedUriStr,
            contentSha256 = decrypted.meta.contentSha256,
            createdAt = if (wire.createdAt > 0L) wire.createdAt else ev.createdAt,
            expiresAt = wire.expiresAt,
            outgoing = false,
            burned = false,
        )
        store.addHistoryItem(historyItem)

        if (wire.kind == "text") {
            eventSink?.onRemoteTextReceived(historyItem, textContent)
        } else if (wire.kind == "image") {
            eventSink?.onRemoteImageReceived(historyItem, savedUri)
        }

        if (historyItem.burnAfterRead) {
            runCatching { api.deleteItem(store.current, wire.itemId) }
            store.markHistoryBurned(wire.itemId)
        }
    }

    private fun saveImageToPictures(bytes: ByteArray, mime: String, filename: String): Uri? {
        val resolver = context.contentResolver
        val normalizedMime = if (mime.startsWith("image/")) mime else "image/png"
        val cleanName = filename.ifBlank { "SnapBeam_${System.currentTimeMillis()}.png" }
        val values = ContentValues().apply {
            put(MediaStore.Images.Media.DISPLAY_NAME, cleanName)
            put(MediaStore.Images.Media.MIME_TYPE, normalizedMime)
            put(MediaStore.Images.Media.RELATIVE_PATH, "${Environment.DIRECTORY_PICTURES}/SnapBeam")
            put(MediaStore.Images.Media.IS_PENDING, 1)
        }
        val uri = resolver.insert(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values) ?: return null
        return try {
            resolver.openOutputStream(uri)?.use { os ->
                os.write(bytes)
                os.flush()
            } ?: error("Cannot open output stream for $uri")
            val finish = ContentValues().apply {
                put(MediaStore.Images.Media.IS_PENDING, 0)
            }
            resolver.update(uri, finish, null, null)
            uri
        } catch (e: Exception) {
            runCatching { resolver.delete(uri, null, null) }
            Log.e(TAG, "Failed saving received image: ${e.message}")
            null
        }
    }

    private fun handleSelfRevoked() {
        store.update { cur ->
            cur.copy(vaultStatus = "revoked")
        }
        _connectionState.value = ConnectionState.REVOKED
        _lastError.value = "此设备已被其他授权设备吊销"
        eventSink?.onVaultRevoked()
    }

    private class CompletableDeferredFlag {
        private val deferred = kotlinx.coroutines.CompletableDeferred<Unit>()
        fun complete() {
            deferred.complete(Unit)
        }
        suspend fun await() {
            deferred.await()
        }
    }

    companion object {
        private const val TAG = "SnapBeamSyncEngine"
        private const val INITIAL_BACKOFF_MS = 1500L
        private const val MAX_BACKOFF_MS = 30_000L
    }
}
