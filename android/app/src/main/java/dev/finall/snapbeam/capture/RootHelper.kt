package dev.finall.snapbeam.capture

import android.content.Context
import android.media.MediaScannerConnection
import android.net.Uri
import android.os.Build
import android.provider.MediaStore
import android.util.Log
import dev.finall.snapbeam.ui.MediaDeleteConfirmActivity
import java.io.File
import java.util.concurrent.TimeUnit

enum class LocalDeleteResult {
    DELETED,
    PENDING_USER_CONFIRM,
    FAILED,
}

object RootHelper {

    private const val TAG = "RootHelper"
    private val EMULATED_STORAGE_REGEX = Regex("^/storage/emulated/(\\d+)(/.+)$")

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

    fun isSuAvailable(checkActiveGrant: Boolean = false): Boolean {
        if (checkActiveGrant) {
            return hasRootAccess()
        }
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

    fun hasRootAccess(): Boolean {
        val (exitCode, output) = runSuCommand("id", timeoutSeconds = 4)
        return exitCode == 0 && output.contains("uid=0")
    }

    fun deleteMediaQuietly(context: Context, uri: Uri, rootEnhance: Boolean): LocalDeleteResult {
        val filePath = resolveFilePath(context, uri)
        val contentUri = uri.toString().takeIf { uri.scheme == "content" }

        if (rootEnhance) {
            val script = buildRootDeleteScript(contentUri = contentUri, filePath = filePath)
            val (exitCode, output) = runSuCommand(script, timeoutSeconds = 6)

            if (!filePath.isNullOrBlank()) {
                runCatching {
                    MediaScannerConnection.scanFile(context, arrayOf(filePath), null, null)
                }
            }

            val deletedByRoot = if (!filePath.isNullOrBlank()) {
                exitCode == 0 && output.contains("SNAPBEAM_FILE_GONE=1")
            } else {
                exitCode == 0 && !mediaRowExists(context, uri)
            }

            if (deletedByRoot) {
                if (mediaRowExists(context, uri)) {
                    runCatching { context.contentResolver.delete(uri, null, null) }
                }
                return LocalDeleteResult.DELETED
            }
            Log.w(TAG, "Root delete did not confirm removal (exit=$exitCode, uri=$uri, path=$filePath, out=${output.trim()})")
        }

        // Standard direct MediaStore delete (succeeds on owned items or older OS)
        val directDeleted = runCatching {
            context.contentResolver.delete(uri, null, null) > 0
        }.onFailure { err ->
            Log.w(TAG, "Non-root delete failed for $uri: ${err.message}")
        }.getOrDefault(false)

        if (directDeleted) {
            return LocalDeleteResult.DELETED
        }

        // Android 11+ scoped storage user-confirmed delete request
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && uri.scheme == "content") {
            val launched = runCatching {
                MediaDeleteConfirmActivity.launch(context, uri)
            }.onFailure { err ->
                Log.w(TAG, "Failed launching delete confirmation for $uri: ${err.message}")
            }.getOrDefault(false)
            if (launched) {
                return LocalDeleteResult.PENDING_USER_CONFIRM
            }
        }

        return LocalDeleteResult.FAILED
    }

    internal fun toDataMediaPath(filePath: String): String? {
        val match = EMULATED_STORAGE_REGEX.matchEntire(filePath) ?: return null
        val userId = match.groupValues[1]
        val relPath = match.groupValues[2]
        return "/data/media/$userId$relPath"
    }

    internal fun buildRootDeleteScript(contentUri: String?, filePath: String?): String {
        val cmds = mutableListOf<String>()

        if (!contentUri.isNullOrBlank() && contentUri.startsWith("content://")) {
            cmds.add("content delete --user 0 --uri ${shellQuote(contentUri)} >/dev/null 2>&1 || true")
        }

        val cleanPath = filePath?.takeIf { it.isNotBlank() }
        val dataMediaPath = cleanPath?.let(::toDataMediaPath)
        if (cleanPath != null) {
            cmds.add("rm -f ${shellQuote(cleanPath)} >/dev/null 2>&1 || true")
            if (dataMediaPath != null) {
                cmds.add("rm -f ${shellQuote(dataMediaPath)} >/dev/null 2>&1 || true")
            }
            cmds.add("content call --user 0 --uri content://media --method scan_file --arg ${shellQuote(cleanPath)} >/dev/null 2>&1 || true")

            val checks = mutableListOf("[ ! -e ${shellQuote(cleanPath)} ]")
            if (dataMediaPath != null) {
                checks.add("[ ! -e ${shellQuote(dataMediaPath)} ]")
            }
            cmds.add("if ${checks.joinToString(" && ")}; then echo SNAPBEAM_FILE_GONE=1; else echo SNAPBEAM_FILE_GONE=0; fi")
        }

        if (cmds.isEmpty()) {
            return "echo SNAPBEAM_FILE_GONE=0"
        }
        return cmds.joinToString("; ")
    }

    private fun shellQuote(value: String): String {
        return "'${value.replace("'", "'\\''")}'"
    }

    private fun runSuCommand(command: String, timeoutSeconds: Long): Pair<Int, String> {
        return runCatching {
            val proc = ProcessBuilder("su", "-c", command)
                .redirectErrorStream(true)
                .start()
            val finished = proc.waitFor(timeoutSeconds, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                return -1 to ""
            }
            val output = proc.inputStream.bufferedReader().readText()
            proc.exitValue() to output
        }.getOrElse { -1 to (it.message ?: "") }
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

    private fun mediaRowExists(context: Context, uri: Uri): Boolean {
        if (uri.scheme != "content") return false
        return runCatching {
            context.contentResolver.query(
                uri,
                arrayOf(MediaStore.Images.Media._ID),
                null,
                null,
                null,
            )?.use { cursor ->
                cursor.moveToFirst()
            } ?: false
        }.getOrDefault(false)
    }
}
