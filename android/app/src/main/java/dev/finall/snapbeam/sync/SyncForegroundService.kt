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
import android.os.IBinder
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
import dev.finall.snapbeam.net.ConnectionState
import dev.finall.snapbeam.net.SyncEventSink
import dev.finall.snapbeam.net.SyncEngine
import dev.finall.snapbeam.overlay.SnapCapsuleManager
import dev.finall.snapbeam.storage.CaptureMode
import dev.finall.snapbeam.storage.SyncHistoryItem
import dev.finall.snapbeam.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap

class SyncForegroundService : Service(), SyncEventSink {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private lateinit var app: SnapBeamApp
    private lateinit var syncEngine: SyncEngine
    private lateinit var notificationManager: NotificationManager
    private lateinit var clipboardManager: ClipboardManager
    private lateinit var capsuleManager: SnapCapsuleManager

    private val pendingScreenshots = ConcurrentHashMap<String, ScreenshotCapture>()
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
        startForegroundCompat(buildOngoingNotification(syncEngine.connectionState.value))

        syncEngine.eventSink = this
        app.attachService(this)
        rootClipboardMonitor = RootClipboardMonitor(this) { text, sourcePkg ->
            handleCapturedClipboardText(text, sourcePkg)
        }
        syncEngine.startRealtimeSync()
        app.screenshotObserver.start()
        syncClipboardMonitorState()

        runCatching { clipboardManager.addPrimaryClipChangedListener(clipListener) }

        serviceScope.launch {
            syncEngine.connectionState.collectLatest { state ->
                notificationManager.notify(ONGOING_NOTIFICATION_ID, buildOngoingNotification(state))
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        app.screenshotObserver.start()
        when (intent?.action) {
            ACTION_REFRESH_OBSERVERS -> {
                app.screenshotObserver.start()
                syncClipboardMonitorState()
                syncEngine.reconnectNow()
            }
            ACTION_PUSH_PENDING_SCREENSHOT -> {
                val id = intent.getStringExtra(EXTRA_CAPTURE_ID)
                val burn = intent.getBooleanExtra(EXTRA_BURN_AFTER_READ, false)
                val notifId = intent.getIntExtra(EXTRA_NOTIFICATION_ID, -1)
                if (notifId > 0) notificationManager.cancel(notifId)
                if (!id.isNullOrBlank()) {
                    pendingScreenshots.remove(id)?.let { capture ->
                        capsuleManager.uploadCapture(capture, burnAfterRead = burn)
                    }
                }
            }
            ACTION_DISMISS_PENDING_SCREENSHOT -> {
                val id = intent.getStringExtra(EXTRA_CAPTURE_ID)
                val notifId = intent.getIntExtra(EXTRA_NOTIFICATION_ID, -1)
                if (notifId > 0) notificationManager.cancel(notifId)
                if (!id.isNullOrBlank()) {
                    pendingScreenshots.remove(id)
                }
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
        app.attachService(null)
        capsuleManager.dismissImmediate()
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    fun onScreenshotDetected(capture: ScreenshotCapture) {
        val state = app.identityStore.current
        if (!state.isVaultJoined) return
        when (state.captureMode) {
            CaptureMode.MANUAL -> Unit
            CaptureMode.AUTO -> {
                capsuleManager.showAutoSyncFeedbackAndUpload(capture)
            }
            CaptureMode.CAPSULE -> {
                val shown = capsuleManager.showCaptureCapsule(capture)
                if (!shown) {
                    postScreenshotFallbackNotification(capture)
                }
            }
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
                Log.w(TAG, "Auto clipboard sync failed: ${it.message}")
            }
        }
    }

    private fun pushCurrentClipboardExplicit() {
        val clip = runCatching { clipboardManager.primaryClip }.getOrNull() ?: return
        val text = PrivacyFilter.extractPlainText(clip) ?: return
        val hash = SnapBeamCrypto.sha256Hex(text.toByteArray(StandardCharsets.UTF_8))
        suppressClipboardHash(hash)
        serviceScope.launch(Dispatchers.IO) {
            runCatching { syncEngine.sendText(text = text, route = "clipboard") }
        }
    }

    // --- SyncEventSink ---

    override fun onRemoteTextReceived(item: SyncHistoryItem, text: String) {
        val hash = SnapBeamCrypto.sha256Hex(text.toByteArray(StandardCharsets.UTF_8))
        suppressClipboardHash(hash)
        serviceScope.launch {
            val copied = runCatching {
                val clip = ClipData.newPlainText("SnapBeam", text)
                if (item.burnAfterRead) {
                    clip.description.extras = PersistableBundle().apply {
                        putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                    }
                }
                clipboardManager.setPrimaryClip(clip)
                true
            }.onFailure {
                Log.w(TAG, "Failed writing remote text to clipboard: ${it.message}")
            }.getOrDefault(false)

            if (!copied) {
                val preview = if (item.burnAfterRead) "阅后即焚文本（已自动清除云端）" else text.take(64)
                postAlertNotification(
                    id = ALERTS_CLIP_BASE_ID + (item.itemId.hashCode() and 0x0FFF),
                    title = "来自 ${item.senderName} 的剪贴板",
                    body = preview,
                )
            }
        }
    }

    override fun onImageSaveAntiLoopPrepare(contentSha256: String) {
        app.screenshotObserver.suppressHash(contentSha256)
    }

    override fun onRemoteImageReceived(item: SyncHistoryItem, imageUri: Uri?) {
        val contentIntent = if (imageUri != null) {
            Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(imageUri, "image/*")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        } else {
            openMainIntent(0)
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            item.itemId.hashCode(),
            contentIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        postAlertNotification(
            id = ALERTS_IMAGE_BASE_ID + (item.itemId.hashCode() and 0x0FFF),
            title = "收到来自 ${item.senderName} 的图片",
            body = if (item.burnAfterRead) "已保存至相册 Pictures/SnapBeam（已从云端焚毁）" else "已保存至相册 Pictures/SnapBeam",
            tapIntent = pendingIntent,
        )
    }

    override fun onDevicePendingNotification(deviceName: String, sasCode: String) {
        val grouped = SnapBeamCrypto.formatSasGrouped(sasCode)
        postAlertNotification(
            id = ALERTS_PENDING_DEVICE_ID,
            title = "新设备请求加入 Vault",
            body = "$deviceName · 安全核验码 $grouped，点击进入审批",
            tapIntent = PendingIntent.getActivity(
                this,
                ALERTS_PENDING_DEVICE_ID,
                openMainIntent(1),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            ),
        )
    }

    override fun onVaultRevoked() {
        postAlertNotification(
            id = ALERTS_REVOKED_ID,
            title = "SnapBeam 设备权限已吊销",
            body = "此设备已退出加密空间，无法继续同步。",
        )
    }

    private fun postScreenshotFallbackNotification(capture: ScreenshotCapture) {
        val captureId = capture.contentSha256.take(16)
        pendingScreenshots[captureId] = capture
        val notifId = ALERTS_SCREENSHOT_BASE_ID + (captureId.hashCode() and 0x0FFF)

        val pushIntent = PendingIntent.getService(
            this,
            notifId * 10 + 1,
            Intent(this, SyncForegroundService::class.java).apply {
                action = ACTION_PUSH_PENDING_SCREENSHOT
                putExtra(EXTRA_CAPTURE_ID, captureId)
                putExtra(EXTRA_BURN_AFTER_READ, false)
                putExtra(EXTRA_NOTIFICATION_ID, notifId)
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val burnIntent = PendingIntent.getService(
            this,
            notifId * 10 + 2,
            Intent(this, SyncForegroundService::class.java).apply {
                action = ACTION_PUSH_PENDING_SCREENSHOT
                putExtra(EXTRA_CAPTURE_ID, captureId)
                putExtra(EXTRA_BURN_AFTER_READ, true)
                putExtra(EXTRA_NOTIFICATION_ID, notifId)
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val dismissIntent = PendingIntent.getService(
            this,
            notifId * 10 + 3,
            Intent(this, SyncForegroundService::class.java).apply {
                action = ACTION_DISMISS_PENDING_SCREENSHOT
                putExtra(EXTRA_CAPTURE_ID, captureId)
                putExtra(EXTRA_NOTIFICATION_ID, notifId)
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val notif = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("检测到新截图，是否加密同步？")
            .setContentText(capture.displayName)
            .setAutoCancel(true)
            .setTimeoutAfter(15_000L)
            .setContentIntent(pushIntent)
            .addAction(0, "推 Mac", pushIntent)
            .addAction(0, "焚毁推", burnIntent)
            .addAction(0, "忽略", dismissIntent)
            .build()
        notificationManager.notify(notifId, notif)
    }

    private fun postAlertNotification(
        id: Int,
        title: String,
        body: String,
        tapIntent: PendingIntent? = null,
    ) {
        val intent = tapIntent ?: PendingIntent.getActivity(
            this,
            id,
            openMainIntent(0),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notif = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(body)
            .setAutoCancel(true)
            .setContentIntent(intent)
            .build()
        notificationManager.notify(id, notif)
    }

    private fun buildOngoingNotification(state: ConnectionState): Notification {
        val cur = app.identityStore.current
        val subtitle = when {
            !cur.isVaultJoined && !cur.isPendingApproval -> "未加入 Vault · 点击完成配对"
            cur.isPendingApproval -> "等待审批 · 核验码 ${SnapBeamCrypto.formatSasGrouped(cur.pendingSasCode)}"
            else -> "${state.label} · Epoch ${cur.currentEpoch} · ${cur.captureMode.label}"
        }
        val openPending = PendingIntent.getActivity(
            this,
            0,
            openMainIntent(0),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_SYNC)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("SnapBeam E2EE")
            .setContentText(subtitle)
            .setOngoing(true)
            .setSilent(true)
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                ONGOING_NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
            )
        } else {
            startForeground(ONGOING_NOTIFICATION_ID, notification)
        }
    }

    private fun createNotificationChannels() {
        val syncChannel = NotificationChannel(
            CHANNEL_SYNC,
            getString(R.string.sync_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            setShowBadge(false)
        }
        val alertsChannel = NotificationChannel(
            CHANNEL_ALERTS,
            getString(R.string.alerts_channel_name),
            NotificationManager.IMPORTANCE_DEFAULT,
        )
        notificationManager.createNotificationChannel(syncChannel)
        notificationManager.createNotificationChannel(alertsChannel)
    }

    companion object {
        private const val TAG = "SyncForegroundService"
        private const val CHANNEL_SYNC = "snapbeam_sync"
        private const val CHANNEL_ALERTS = "snapbeam_alerts"
        private const val ONGOING_NOTIFICATION_ID = 1001
        private const val ALERTS_PENDING_DEVICE_ID = 2001
        private const val ALERTS_REVOKED_ID = 2002
        private const val ALERTS_CLIP_BASE_ID = 3000
        private const val ALERTS_IMAGE_BASE_ID = 4000
        private const val ALERTS_SCREENSHOT_BASE_ID = 5000
        private const val ANTI_LOOP_WINDOW_MS = 10_000L

        const val ACTION_REFRESH_OBSERVERS = "dev.finall.snapbeam.action.REFRESH_OBSERVERS"
        const val ACTION_PUSH_PENDING_SCREENSHOT = "dev.finall.snapbeam.action.PUSH_PENDING_SCREENSHOT"
        const val ACTION_DISMISS_PENDING_SCREENSHOT = "dev.finall.snapbeam.action.DISMISS_PENDING_SCREENSHOT"
        const val ACTION_PUSH_CURRENT_CLIPBOARD = "dev.finall.snapbeam.action.PUSH_CURRENT_CLIPBOARD"
        const val EXTRA_CAPTURE_ID = "capture_id"
        const val EXTRA_BURN_AFTER_READ = "burn_after_read"
        const val EXTRA_NOTIFICATION_ID = "notification_id"

        fun start(context: Context, action: String? = null) {
            val intent = Intent(context, SyncForegroundService::class.java)
            if (action != null) intent.action = action
            ContextCompat.startForegroundService(context, intent)
        }
    }
}
