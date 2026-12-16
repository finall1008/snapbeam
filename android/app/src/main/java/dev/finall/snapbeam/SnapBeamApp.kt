package dev.finall.snapbeam

import android.app.Application
import android.content.Context
import dev.finall.snapbeam.capture.ScreenshotObserver
import dev.finall.snapbeam.net.SnapBeamApiClient
import dev.finall.snapbeam.net.SyncEngine
import dev.finall.snapbeam.overlay.SnapCapsuleManager
import dev.finall.snapbeam.storage.IdentityStore
import dev.finall.snapbeam.sync.SyncForegroundService
import java.util.concurrent.ConcurrentHashMap

class SnapBeamApp : Application() {

    lateinit var identityStore: IdentityStore
        private set

    lateinit var apiClient: SnapBeamApiClient
        private set

    lateinit var syncEngine: SyncEngine
        private set

    lateinit var capsuleManager: SnapCapsuleManager
        private set

    lateinit var screenshotObserver: ScreenshotObserver
        private set

    private val suppressedClipboardHashes = ConcurrentHashMap<String, Long>()

    @Volatile
    private var activeServiceRef: SyncForegroundService? = null

    override fun onCreate() {
        super.onCreate()
        identityStore = IdentityStore(this)
        apiClient = SnapBeamApiClient()
        syncEngine = SyncEngine(this, identityStore, apiClient)
        capsuleManager = SnapCapsuleManager(this, identityStore, syncEngine)
        screenshotObserver = ScreenshotObserver(this, identityStore) { capture ->
            val svc = activeServiceRef
            if (svc != null) {
                svc.onScreenshotDetected(capture)
            } else {
                // Service may not be bound/started yet; trigger directly via capsuleManager
                val state = identityStore.current
                if (state.isVaultJoined) {
                    when (state.captureMode) {
                        dev.finall.snapbeam.storage.CaptureMode.AUTO -> capsuleManager.showAutoSyncFeedbackAndUpload(capture)
                        dev.finall.snapbeam.storage.CaptureMode.CAPSULE -> capsuleManager.showCaptureCapsule(capture)
                        dev.finall.snapbeam.storage.CaptureMode.MANUAL -> Unit
                    }
                }
            }
        }
    }

    internal fun attachService(service: SyncForegroundService?) {
        activeServiceRef = service
    }

    fun suppressClipboardHash(sha256: String, windowMs: Long = 10_000L) {
        if (sha256.isBlank()) return
        suppressedClipboardHashes[sha256.lowercase()] = System.currentTimeMillis() + windowMs
    }

    fun isClipboardHashSuppressed(sha256: String): Boolean {
        val now = System.currentTimeMillis()
        suppressedClipboardHashes.entries.removeIf { it.value < now }
        val expiry = suppressedClipboardHashes[sha256.lowercase()] ?: return false
        return expiry >= now
    }

    companion object {
        fun from(context: Context): SnapBeamApp =
            context.applicationContext as SnapBeamApp
    }
}
