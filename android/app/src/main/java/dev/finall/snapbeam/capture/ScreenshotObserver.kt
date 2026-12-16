package dev.finall.snapbeam.capture

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.database.ContentObserver
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.util.Log
import androidx.core.content.ContextCompat
import dev.finall.snapbeam.crypto.SnapBeamCrypto
import dev.finall.snapbeam.storage.IdentityStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap

data class ScreenshotCapture(
    val uri: Uri,
    val displayName: String,
    val mimeType: String,
    val bytes: ByteArray,
    val contentSha256: String,
    val originApp: String,
)

class ScreenshotObserver(
    private val context: Context,
    private val store: IdentityStore,
    private val onScreenshotCaptured: (ScreenshotCapture) -> Unit,
) : ContentObserver(Handler(Looper.getMainLooper())) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val processedMediaIds = ConcurrentHashMap<Long, Long>()
    private val suppressedHashes = ConcurrentHashMap<String, Long>()

    @Volatile
    private var registered = false

    fun start() {
        if (registered) return
        if (!hasMediaPermission(context)) return
        runCatching {
            context.contentResolver.registerContentObserver(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                true,
                this,
            )
            registered = true
        }.onFailure {
            Log.w(TAG, "Failed to register ScreenshotObserver: ${it.message}")
        }
    }

    fun stop() {
        if (!registered) return
        runCatching {
            context.contentResolver.unregisterContentObserver(this)
        }
        registered = false
    }

    fun suppressHash(contentSha256: String, windowMs: Long = ANTI_LOOP_WINDOW_MS) {
        if (contentSha256.isBlank()) return
        suppressedHashes[contentSha256.lowercase()] = System.currentTimeMillis() + windowMs
    }

    fun isHashSuppressed(contentSha256: String): Boolean {
        val now = System.currentTimeMillis()
        suppressedHashes.entries.removeIf { it.value < now }
        val expiry = suppressedHashes[contentSha256.lowercase()] ?: return false
        return expiry >= now
    }

    override fun onChange(selfChange: Boolean, uri: Uri?) {
        super.onChange(selfChange, uri)
        if (!hasMediaPermission(context)) return
        scope.launch {
            // Allow MediaStore to flush IS_PENDING -> 0 on MIUI/HyperOS/AOSP
            delay(400)
            inspectRecentScreenshots(uri)
        }
    }

    private fun inspectRecentScreenshots(changedUri: Uri?) {
        val resolver = context.contentResolver
        val projection = arrayOf(
            MediaStore.Images.Media._ID,
            MediaStore.Images.Media.DISPLAY_NAME,
            MediaStore.Images.Media.MIME_TYPE,
            MediaStore.Images.Media.RELATIVE_PATH,
            MediaStore.Images.Media.IS_PENDING,
            MediaStore.Images.Media.DATE_ADDED,
            MediaStore.Images.Media.SIZE,
            MediaStore.Images.Media.OWNER_PACKAGE_NAME,
        )

        val nowSec = System.currentTimeMillis() / 1000L
        val targetUri = if (changedUri != null && changedUri.toString().startsWith(MediaStore.Images.Media.EXTERNAL_CONTENT_URI.toString())) {
            changedUri
        } else {
            MediaStore.Images.Media.EXTERNAL_CONTENT_URI
        }

        val useSpecificRow = targetUri != MediaStore.Images.Media.EXTERNAL_CONTENT_URI &&
            runCatching { targetUri.lastPathSegment?.toLongOrNull() != null }.getOrDefault(false)

        val selection = if (useSpecificRow) {
            null
        } else {
            "${MediaStore.Images.Media.DATE_ADDED} >= ?"
        }
        val selectionArgs = if (useSpecificRow) null else arrayOf((nowSec - 30L).toString())
        val sortOrder = "${MediaStore.Images.Media.DATE_ADDED} DESC"

        runCatching {
            resolver.query(targetUri, projection, selection, selectionArgs, sortOrder)?.use { cursor ->
                val idIdx = cursor.getColumnIndex(MediaStore.Images.Media._ID)
                val nameIdx = cursor.getColumnIndex(MediaStore.Images.Media.DISPLAY_NAME)
                val mimeIdx = cursor.getColumnIndex(MediaStore.Images.Media.MIME_TYPE)
                val pathIdx = cursor.getColumnIndex(MediaStore.Images.Media.RELATIVE_PATH)
                val pendingIdx = cursor.getColumnIndex(MediaStore.Images.Media.IS_PENDING)
                val addedIdx = cursor.getColumnIndex(MediaStore.Images.Media.DATE_ADDED)
                val sizeIdx = cursor.getColumnIndex(MediaStore.Images.Media.SIZE)
                val ownerIdx = cursor.getColumnIndex(MediaStore.Images.Media.OWNER_PACKAGE_NAME)

                var checked = 0
                while (cursor.moveToNext() && checked < 5) {
                    checked++
                    if (idIdx < 0) continue
                    val id = cursor.getLong(idIdx)
                    val isPending = if (pendingIdx >= 0) cursor.getInt(pendingIdx) else 0
                    if (isPending != 0) continue

                    val size = if (sizeIdx >= 0) cursor.getLong(sizeIdx) else 0L
                    if (size <= 0L || size > MAX_SCREENSHOT_BYTES) continue

                    val dateAdded = if (addedIdx >= 0) cursor.getLong(addedIdx) else 0L
                    if (dateAdded > 0L && nowSec - dateAdded > 60L) continue

                    val relativePath = if (pathIdx >= 0) cursor.getString(pathIdx).orEmpty() else ""
                    if (relativePath.contains("SnapBeam", ignoreCase = true)) continue

                    val displayName = if (nameIdx >= 0) cursor.getString(nameIdx).orEmpty() else ""
                    if (!looksLikeScreenshot(relativePath, displayName)) continue

                    val nowMs = System.currentTimeMillis()
                    processedMediaIds.entries.removeIf { nowMs - it.value > 120_000L }
                    if (processedMediaIds.putIfAbsent(id, nowMs) != null) continue

                    val ownerPkg = if (ownerIdx >= 0) cursor.getString(ownerIdx).orEmpty() else ""
                    val settings = store.current
                    if (PrivacyFilter.shouldFilterScreenshot(displayName, ownerPkg, settings.blacklistPackages)) {
                        Log.i(TAG, "Filtered sensitive screenshot $displayName ($ownerPkg)")
                        continue
                    }

                    val itemUri = Uri.withAppendedPath(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, id.toString())
                    val bytes = resolver.openInputStream(itemUri)?.use { it.readBytes() } ?: continue
                    if (bytes.isEmpty() || bytes.size > MAX_SCREENSHOT_BYTES) continue

                    val sha = SnapBeamCrypto.sha256Hex(bytes)
                    if (isHashSuppressed(sha)) {
                        Log.i(TAG, "Suppressed anti-loop screenshot $displayName")
                        continue
                    }
                    suppressHash(sha)

                    val mimeType = (if (mimeIdx >= 0) cursor.getString(mimeIdx) else null)
                        ?.takeIf { it.startsWith("image/") } ?: "image/png"
                    val originApp = PrivacyFilter.extractOriginPackageFromScreenshot(displayName, ownerPkg)

                    onScreenshotCaptured(
                        ScreenshotCapture(
                            uri = itemUri,
                            displayName = displayName.ifBlank { "Screenshot_$id.png" },
                            mimeType = mimeType,
                            bytes = bytes,
                            contentSha256 = sha,
                            originApp = originApp,
                        ),
                    )
                    break
                }
            }
        }.onFailure {
            Log.w(TAG, "Failed querying MediaStore screenshots: ${it.message}")
        }
    }

    private fun looksLikeScreenshot(relativePath: String, displayName: String): Boolean {
        if (relativePath.contains("Screenshot", ignoreCase = true)) return true
        if (displayName.startsWith("Screenshot", ignoreCase = true)) return true
        if (displayName.startsWith("截屏") || displayName.contains("screenshot", ignoreCase = true)) return true
        return false
    }

    companion object {
        private const val TAG = "ScreenshotObserver"
        private const val ANTI_LOOP_WINDOW_MS = 10_000L
        private const val MAX_SCREENSHOT_BYTES = 24 * 1024 * 1024

        fun hasMediaPermission(context: Context): Boolean {
            if (ContextCompat.checkSelfPermission(context, Manifest.permission.READ_MEDIA_IMAGES) ==
                PackageManager.PERMISSION_GRANTED
            ) {
                return true
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED) ==
                PackageManager.PERMISSION_GRANTED
            ) {
                return true
            }
            return false
        }
    }
}
