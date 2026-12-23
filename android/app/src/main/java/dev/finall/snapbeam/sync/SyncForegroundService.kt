package dev.finall.snapbeam.sync

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PersistableBundle
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import dev.finall.snapbeam.R
import dev.finall.snapbeam.SnapBeamApp
import dev.finall.snapbeam.capture.PrivacyFilter
import dev.finall.snapbeam.capture.RootClipboardMonitor
import dev.finall.snapbeam.capture.ScreenshotCapture
import dev.finall.snapbeam.crypto.SnapBeamCrypto
import dev.finall.snapbeam.net.SyncEventSink
import dev.finall.snapbeam.net.SyncEngine
import dev.finall.snapbeam.overlay.SnapCapsuleManager
import dev.finall.snapbeam.storage.CaptureMode
import dev.finall.snapbeam.storage.ClipboardImageCache
import dev.finall.snapbeam.storage.SyncHistoryItem
import dev.finall.snapbeam.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

class SyncForegroundService : Service(), SyncEventSink {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private lateinit var app: SnapBeamApp
    private lateinit var syncEngine: SyncEngine
    private lateinit var notificationManager: NotificationManager
    private lateinit var clipboardManager: ClipboardManager
    private lateinit var capsuleManager: SnapCapsuleManager
    private lateinit var rootClipboardMonitor: RootClipboardMonitor

    private val clipListener = ClipboardManager.OnPrimaryClipChangedListener {
        handleLocalClipboardChanged()
    }

    override fun onCreate() {
        super.onCreate()
        app = SnapBeamApp.from(this)
        syncEngine = app.syncEngine
        capsuleManager = app.capsuleManager
        notificationManager = getSystemService(NotificationManager::class.java)
        clipboardManager = getSystemService(ClipboardManager::class.java)

        createNotificationChannels()
        startForegroundCompat(buildOngoingNotification())

        syncEngine.eventSink = this
        app.attachService(this)
        rootClipboardMonitor = RootClipboardMonitor(
            context = this,
            onTextCaptured = ::handleCapturedClipboardText,
            onImageCaptured = ::handleCapturedClipboardImage,
        )
        syncEngine.startRealtimeSync()
        app.screenshotObserver.start()
        syncClipboardMonitorState()

        runCatching { clipboardManager.addPrimaryClipChangedListener(clipListener) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        app.screenshotObserver.start()
        when (intent?.action) {
            ACTION_REFRESH_OBSERVERS -> {
                app.screenshotObserver.start()
                syncClipboardMonitorState()
                syncEngine.reconnectNow()
            }
            ACTION_PUSH_CURRENT_CLIPBOARD -> {
                pushCurrentClipboardExplicit()
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        runCatching { clipboardManager.removePrimaryClipChangedListener(clipListener) }
        if (::rootClipboardMonitor.isInitialized) {
            rootClipboardMonitor.stop()
        }
        app.screenshotObserver.stop()
        if (syncEngine.eventSink === this) {
            syncEngine.eventSink = null
        }
        syncEngine.stopRealtimeSync()
        app.attachService(null)
        capsuleManager.dismissImmediate()
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        super.onTaskRemoved(rootIntent)
        if (!app.identityStore.current.isVaultJoined) return
        runCatching {
            start(applicationContext, ACTION_REFRESH_OBSERVERS)
        }.onFailure {
            Log.w(TAG, "Failed restarting service after task removal: ${it.message}")
        }
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        Log.w(TAG, "Foreground service timeout (type=$fgsType); restarting sync service")
        stopSelf(startId)
        if (!app.identityStore.current.isVaultJoined) return
        Handler(Looper.getMainLooper()).postDelayed({
            runCatching {
                start(applicationContext, ACTION_REFRESH_OBSERVERS)
            }.onFailure {
                Log.w(TAG, "Failed restarting service after timeout: ${it.message}")
            }
        }, 1_000L)
    }

    override fun onBind(intent: Intent?): IBinder? = null

    fun onScreenshotDetected(capture: ScreenshotCapture) {
        val state = app.identityStore.current
        if (!state.isVaultJoined) return
        when (state.captureMode) {
            CaptureMode.MANUAL -> Unit
            CaptureMode.AUTO -> capsuleManager.showAutoSyncFeedbackAndUpload(capture)
            CaptureMode.CAPSULE -> capsuleManager.showCaptureCapsule(capture)
        }
    }

    fun suppressClipboardHash(sha256: String) {
        app.suppressClipboardHash(sha256, ANTI_LOOP_WINDOW_MS)
    }

    private fun isClipboardHashSuppressed(sha256: String): Boolean {
        return app.isClipboardHashSuppressed(sha256)
    }

    private fun syncClipboardMonitorState() {
        if (!::rootClipboardMonitor.isInitialized) return
        val state = app.identityStore.current
        if (state.isVaultJoined && state.autoSyncClipboard) {
            rootClipboardMonitor.start()
        } else {
            rootClipboardMonitor.stop()
        }
    }

    private fun handleLocalClipboardChanged() {
        val state = app.identityStore.current
        if (!state.isVaultJoined || !state.autoSyncClipboard) return
        val clip = runCatching { clipboardManager.primaryClip }.getOrNull() ?: return
        if (PrivacyFilter.isClipboardSensitive(clip)) return

        val imageMeta = extractClipboardImageUri(clip)
        if (imageMeta != null) {
            val (uri, mime) = imageMeta
            if (uri.authority.equals("$packageName.fileprovider", ignoreCase = true)) {
                return
            }
            serviceScope.launch(Dispatchers.IO) {
                val bytes = readUriBytesBounded(uri) ?: return@launch
                val ext = ClipboardImageCache.extensionForMimeOrBytes(mime, bytes)
                handleCapturedClipboardImage(
                    bytes = bytes,
                    mime = mime,
                    filename = "clipboard.$ext",
                    sourcePkg = "",
                )
            }
            return
        }

        val text = PrivacyFilter.extractPlainText(clip) ?: return
        handleCapturedClipboardText(text, sourcePkg = "")
    }

    private fun handleCapturedClipboardText(text: String, sourcePkg: String) {
        val state = app.identityStore.current
        if (!state.isVaultJoined || !state.autoSyncClipboard) return
        if (sourcePkg.equals(packageName, ignoreCase = true)) return
        if (PrivacyFilter.isPackageBlacklisted(sourcePkg, state.blacklistPackages)) {
            Log.i(TAG, "Filtered clipboard text from blacklisted app $sourcePkg")
            return
        }
        val hash = SnapBeamCrypto.sha256Hex(text.toByteArray(StandardCharsets.UTF_8))
        if (isClipboardHashSuppressed(hash)) return
        suppressClipboardHash(hash)
        val origin = sourcePkg.ifBlank { packageName }
        serviceScope.launch(Dispatchers.IO) {
            runCatching {
                syncEngine.sendText(text = text, originApp = origin, route = "clipboard")
            }.onFailure {
                Log.w(TAG, "Auto clipboard text sync failed: ${it.message}")
            }
        }
    }

    private fun handleCapturedClipboardImage(
        bytes: ByteArray,
        mime: String,
        filename: String,
        sourcePkg: String,
    ) {
        val state = app.identityStore.current
        if (!state.isVaultJoined || !state.autoSyncClipboard) return
        if (bytes.isEmpty() || bytes.size > MAX_CLIP_IMAGE_BYTES) return
        if (sourcePkg.equals(packageName, ignoreCase = true)) return
        if (PrivacyFilter.isPackageBlacklisted(sourcePkg, state.blacklistPackages)) {
            Log.i(TAG, "Filtered clipboard image from blacklisted app $sourcePkg")
            return
        }
        val hash = SnapBeamCrypto.sha256Hex(bytes)
        if (isClipboardHashSuppressed(hash)) return
        suppressClipboardHash(hash)
        val normalizedMime = if (mime.startsWith("image/", ignoreCase = true)) mime else "image/png"
        val ext = ClipboardImageCache.extensionForMimeOrBytes(normalizedMime, bytes)
        val safeName = filename.ifBlank { "clipboard.$ext" }
        val origin = sourcePkg.ifBlank { packageName }
        serviceScope.launch(Dispatchers.IO) {
            runCatching {
                syncEngine.sendImage(
                    imageBytes = bytes,
                    mime = normalizedMime,
                    filename = safeName,
                    originApp = origin,
                    route = "clipboard",
                )
            }.onFailure {
                Log.w(TAG, "Auto clipboard image sync failed: ${it.message}")
            }
        }
    }

    private fun pushCurrentClipboardExplicit() {
        val clip = runCatching { clipboardManager.primaryClip }.getOrNull() ?: return
        if (PrivacyFilter.isClipboardSensitive(clip)) return

        val imageMeta = extractClipboardImageUri(clip)
        if (imageMeta != null) {
            val (uri, mime) = imageMeta
            serviceScope.launch(Dispatchers.IO) {
                val bytes = readUriBytesBounded(uri) ?: return@launch
                val hash = SnapBeamCrypto.sha256Hex(bytes)
                suppressClipboardHash(hash)
                val ext = ClipboardImageCache.extensionForMimeOrBytes(mime, bytes)
                runCatching {
                    syncEngine.sendImage(
                        imageBytes = bytes,
                        mime = mime,
                        filename = "clipboard.$ext",
                        originApp = packageName,
                        route = "clipboard",
                    )
                }.onFailure {
                    Log.w(TAG, "Explicit clipboard image push failed: ${it.message}")
                }
            }
            return
        }

        val text = PrivacyFilter.extractPlainText(clip) ?: return
        val hash = SnapBeamCrypto.sha256Hex(text.toByteArray(StandardCharsets.UTF_8))
        suppressClipboardHash(hash)
        serviceScope.launch(Dispatchers.IO) {
            runCatching { syncEngine.sendText(text = text, route = "clipboard") }
        }
    }

    private fun extractClipboardImageUri(clip: ClipData): Pair<Uri, String>? {
        if (clip.itemCount <= 0) return null
        val uri = clip.getItemAt(0).uri ?: return null
        val desc = clip.description
        for (i in 0 until desc.mimeTypeCount) {
            val mt = desc.getMimeType(i)
            if (mt.startsWith("image/", ignoreCase = true)) {
                return uri to mt
            }
        }
        val resolved = runCatching { contentResolver.getType(uri) }.getOrNull()
        if (resolved != null && resolved.startsWith("image/", ignoreCase = true)) {
            return uri to resolved
        }
        return null
    }

    private fun readUriBytesBounded(uri: Uri): ByteArray? {
        return runCatching {
            contentResolver.openInputStream(uri)?.use { input ->
                val baos = ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                var total = 0
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    total += n
                    if (total > MAX_CLIP_IMAGE_BYTES) return@runCatching null
                    baos.write(buf, 0, n)
                }
                val bytes = baos.toByteArray()
                bytes.takeIf { it.isNotEmpty() }
            }
        }.onFailure {
            Log.w(TAG, "Failed reading clipboard image URI $uri: ${it.message}")
        }.getOrNull()
    }

    // --- SyncEventSink ---

    override fun onRemoteTextReceived(item: SyncHistoryItem, text: String) {
        if (!app.identityStore.current.autoSyncClipboard) return
        val hash = SnapBeamCrypto.sha256Hex(text.toByteArray(StandardCharsets.UTF_8))
        suppressClipboardHash(hash)
        serviceScope.launch {
            runCatching {
                val clip = ClipData.newPlainText("SnapBeam", text)
                if (item.burnAfterRead) {
                    clip.description.extras = PersistableBundle().apply {
                        putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                    }
                }
                clipboardManager.setPrimaryClip(clip)
            }.onFailure {
                Log.w(TAG, "Failed writing remote text to clipboard: ${it.message}")
            }
        }
    }

    override fun onImageSaveAntiLoopPrepare(contentSha256: String) {
        app.screenshotObserver.suppressHash(contentSha256)
    }

    override fun onRemoteImageReceived(item: SyncHistoryItem, imageUri: Uri?) {
        if (!app.identityStore.current.autoSyncClipboard) return
        if (imageUri == null) return
        suppressClipboardHash(item.contentSha256)
        serviceScope.launch {
            runCatching {
                val clip = ClipData.newUri(contentResolver, "SnapBeam", imageUri)
                if (item.burnAfterRead) {
                    clip.description.extras = PersistableBundle().apply {
                        putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                    }
                }
                clipboardManager.setPrimaryClip(clip)
            }.onFailure {
                Log.w(TAG, "Failed writing remote image to clipboard: ${it.message}")
            }
        }
    }

    override fun onDevicePendingNotification(deviceName: String, sasCode: String) = Unit

    override fun onVaultRevoked() = Unit

    private fun buildOngoingNotification(): Notification {
        val openPending = PendingIntent.getActivity(
            this,
            0,
            openMainIntent(0),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_SYNC)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("SnapBeam")
            .setOngoing(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .setContentIntent(openPending)
            .build()
    }

    private fun openMainIntent(tabIndex: Int): Intent {
        return Intent(this, MainActivity::class.java).apply {
            putExtra(MainActivity.EXTRA_INITIAL_TAB, tabIndex)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
    }

    private fun startForegroundCompat(notification: Notification) {
        when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE -> {
                startForeground(
                    ONGOING_NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                )
            }
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q -> {
                startForeground(
                    ONGOING_NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
                )
            }
            else -> startForeground(ONGOING_NOTIFICATION_ID, notification)
        }
    }

    private fun createNotificationChannels() {
        runCatching { notificationManager.deleteNotificationChannel(LEGACY_CHANNEL_ALERTS) }
        val syncChannel = NotificationChannel(
            CHANNEL_SYNC,
            getString(R.string.sync_channel_name),
            NotificationManager.IMPORTANCE_MIN,
        ).apply {
            setShowBadge(false)
            setSound(null, null)
            enableVibration(false)
            enableLights(false)
        }
        notificationManager.createNotificationChannel(syncChannel)
    }

    companion object {
        private const val TAG = "SyncForegroundService"
        private const val CHANNEL_SYNC = "snapbeam_sync"
        private const val LEGACY_CHANNEL_ALERTS = "snapbeam_alerts"
        private const val ONGOING_NOTIFICATION_ID = 1001
        private const val ANTI_LOOP_WINDOW_MS = 10_000L
        private const val MAX_CLIP_IMAGE_BYTES = 20 * 1024 * 1024

        const val ACTION_REFRESH_OBSERVERS = "dev.finall.snapbeam.action.REFRESH_OBSERVERS"
        const val ACTION_PUSH_CURRENT_CLIPBOARD = "dev.finall.snapbeam.action.PUSH_CURRENT_CLIPBOARD"

        fun start(context: Context, action: String? = null) {
            val intent = Intent(context, SyncForegroundService::class.java)
            if (action != null) intent.action = action
            ContextCompat.startForegroundService(context, intent)
        }
    }
}
