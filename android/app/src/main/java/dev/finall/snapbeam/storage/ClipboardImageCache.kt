package dev.finall.snapbeam.storage

import android.content.Context
import android.net.Uri
import android.util.Log
import androidx.core.content.FileProvider
import java.io.File
import java.util.Locale

object ClipboardImageCache {

    private const val TAG = "ClipboardImageCache"
    private const val DIR_NAME = "clipboard_images"
    internal const val MAX_CACHED_IMAGES = 20

    fun saveForClipboard(
        context: Context,
        itemId: String,
        bytes: ByteArray,
        mime: String,
    ): Uri? {
        if (bytes.isEmpty()) return null
        return runCatching {
            val dir = File(context.cacheDir, DIR_NAME).apply { mkdirs() }
            val safeId = sanitizeItemId(itemId)
            val ext = extensionForMimeOrBytes(mime, bytes)
            val target = File(dir, "clip_${safeId}.$ext")
            val tmp = File(dir, "clip_${safeId}.${System.nanoTime()}.tmp")
            tmp.writeBytes(bytes)
            if (!tmp.renameTo(target)) {
                runCatching { tmp.delete() }
                target.writeBytes(bytes)
            }
            pruneOldFiles(dir, MAX_CACHED_IMAGES)
            FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", target)
        }.onFailure { err ->
            Log.e(TAG, "Failed writing clipboard image cache: ${err.message}")
        }.getOrNull()
    }

    internal fun sanitizeItemId(itemId: String): String {
        val cleaned = itemId.replace(Regex("[^a-zA-Z0-9_-]"), "").take(24)
        return cleaned.ifEmpty { System.currentTimeMillis().toString() }
    }

    internal fun extensionForMimeOrBytes(mime: String, bytes: ByteArray): String {
        if (bytes.size >= 4 &&
            bytes[0] == 0x89.toByte() &&
            bytes[1] == 0x50.toByte() &&
            bytes[2] == 0x4E.toByte() &&
            bytes[3] == 0x47.toByte()
        ) {
            return "png"
        }
        if (bytes.size >= 3 &&
            bytes[0] == 0xFF.toByte() &&
            bytes[1] == 0xD8.toByte() &&
            bytes[2] == 0xFF.toByte()
        ) {
            return "jpg"
        }
        if (bytes.size >= 12 &&
            bytes[0] == 'R'.code.toByte() &&
            bytes[1] == 'I'.code.toByte() &&
            bytes[2] == 'F'.code.toByte() &&
            bytes[3] == 'F'.code.toByte() &&
            bytes[8] == 'W'.code.toByte() &&
            bytes[9] == 'E'.code.toByte() &&
            bytes[10] == 'B'.code.toByte() &&
            bytes[11] == 'P'.code.toByte()
        ) {
            return "webp"
        }
        if (bytes.size >= 4 &&
            bytes[0] == 'G'.code.toByte() &&
            bytes[1] == 'I'.code.toByte() &&
            bytes[2] == 'F'.code.toByte() &&
            bytes[3] == '8'.code.toByte()
        ) {
            return "gif"
        }
        val lowered = mime.lowercase(Locale.US)
        return when {
            lowered.contains("jpeg") || lowered.contains("jpg") -> "jpg"
            lowered.contains("webp") -> "webp"
            lowered.contains("gif") -> "gif"
            lowered.contains("bmp") -> "bmp"
            else -> "png"
        }
    }

    internal fun pruneOldFiles(dir: File, maxFiles: Int = MAX_CACHED_IMAGES) {
        if (!dir.isDirectory || maxFiles < 1) return
        val files = dir.listFiles { f -> f.isFile && !f.name.endsWith(".tmp") } ?: return
        if (files.size <= maxFiles) return
        val sortedDesc = files.sortedByDescending { it.lastModified() }
        sortedDesc.drop(maxFiles).forEach { stale ->
            runCatching { stale.delete() }
        }
    }
}
