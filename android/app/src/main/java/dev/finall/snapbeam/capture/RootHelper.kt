package dev.finall.snapbeam.capture

import android.content.Context
import android.media.MediaScannerConnection
import android.net.Uri
import android.provider.MediaStore
import android.util.Log
import java.io.File
import java.util.concurrent.TimeUnit

object RootHelper {

    private const val TAG = "RootHelper"

    private val COMMON_SU_PATHS = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/su/bin/su",
        "/vendor/bin/su",
        "/data/local/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
    )

    fun isSuAvailable(): Boolean {
        if (COMMON_SU_PATHS.any { File(it).canExecute() }) {
            return true
        }
        return runCatching {
            val proc = ProcessBuilder("which", "su")
                .redirectErrorStream(true)
                .start()
            val finished = proc.waitFor(2, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                return false
            }
            val output = proc.inputStream.bufferedReader().readText().trim()
            proc.exitValue() == 0 && output.isNotEmpty()
        }.getOrDefault(false)
    }

    fun deleteMediaQuietly(context: Context, uri: Uri, rootEnhance: Boolean): Boolean {
        val filePath = resolveFilePath(context, uri)
        if (rootEnhance && !filePath.isNullOrBlank() && isSuAvailable()) {
            val rootDeleted = runCatching {
                val escaped = filePath.replace("'", "'\\''")
                val proc = ProcessBuilder("su", "-c", "rm -f '$escaped'")
                    .redirectErrorStream(true)
                    .start()
                val done = proc.waitFor(4, TimeUnit.SECONDS)
                if (!done) {
                    proc.destroyForcibly()
                    false
                } else {
                    proc.exitValue() == 0
                }
            }.getOrDefault(false)
            if (rootDeleted) {
                runCatching {
                    context.contentResolver.delete(uri, null, null)
                    MediaScannerConnection.scanFile(context, arrayOf(filePath), null, null)
                }
                return true
            }
        }

        // Graceful fallback without Root
        return runCatching {
            val rows = context.contentResolver.delete(uri, null, null)
            rows > 0
        }.onFailure { err ->
            Log.w(TAG, "Non-root delete failed for $uri: ${err.message}")
        }.getOrDefault(false)
    }

    private fun resolveFilePath(context: Context, uri: Uri): String? {
        if (uri.scheme == "file") return uri.path
        return runCatching {
            context.contentResolver.query(
                uri,
                arrayOf(MediaStore.Images.Media.DATA),
                null,
                null,
                null,
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(MediaStore.Images.Media.DATA)
                    if (idx >= 0) cursor.getString(idx) else null
                } else {
                    null
                }
            }
        }.getOrNull()
    }
}
