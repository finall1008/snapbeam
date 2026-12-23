package dev.finall.snapbeam.capture

import android.content.Context
import android.net.Uri
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.coroutines.coroutineContext

class RootClipboardMonitor(
    private val context: Context,
    private val onTextCaptured: (text: String, sourcePkg: String) -> Unit,
    private val onImageCaptured: (bytes: ByteArray, mime: String, filename: String, sourcePkg: String) -> Unit,
) {
    sealed interface DaemonEvent {
        data class Ready(val uid: Int) : DaemonEvent
        data class Clip(val text: String, val sourcePkg: String) : DaemonEvent
        data class ImageUri(val uri: String, val mime: String, val sourcePkg: String) : DaemonEvent
        data class Skipped(val reason: String, val sourcePkg: String) : DaemonEvent
        data class Error(val message: String) : DaemonEvent
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val procLock = Any()

    private var loopJob: Job? = null
    private var currentProcess: Process? = null

    @Volatile
    private var lastEmittedImageSha256: String = ""

    @Volatile
    var isDaemonReady: Boolean = false
        private set

    fun start() {
        if (loopJob?.isActive == true) return
        loopJob = scope.launch {
            var failures = 0
            var backoffMs = INITIAL_BACKOFF_MS
            while (isActive) {
                val apkPath = context.applicationInfo.sourceDir
                if (apkPath.isNullOrBlank()) {
                    Log.w(TAG, "Missing application sourceDir; cannot start RootClipboardDaemon")
                    break
                }

                isDaemonReady = false
                val startMs = System.currentTimeMillis()
                val exitCode = runDaemonSession(apkPath)
                isDaemonReady = false

                if (!isActive) break

                val ranDurationMs = System.currentTimeMillis() - startMs
                if (ranDurationMs >= STABLE_SESSION_MS) {
                    failures = 0
                    backoffMs = INITIAL_BACKOFF_MS
                } else {
                    failures++
                    Log.w(TAG, "RootClipboardDaemon exited (code=$exitCode, attempt=$failures/$MAX_FAILURES)")
                    if (failures >= MAX_FAILURES) {
                        Log.w(TAG, "RootClipboardDaemon repeatedly exited early; retrying in ${MAX_BACKOFF_MS}ms")
                        delay(MAX_BACKOFF_MS)
                        failures = 0
                        backoffMs = INITIAL_BACKOFF_MS
                    } else {
                        delay(backoffMs)
                        backoffMs = (backoffMs * 2).coerceAtMost(MAX_BACKOFF_MS)
                    }
                }
            }
        }
    }

    fun stop() {
        loopJob?.cancel()
        loopJob = null
        isDaemonReady = false
        terminateCurrentProcess()
    }

    private suspend fun runDaemonSession(apkPath: String): Int {
        val inner = "CLASSPATH=${shellQuote(apkPath)} /system/bin/app_process64 / dev.finall.snapbeam.capture.RootClipboardDaemon --ignore-pkg ${shellQuote(context.packageName)}"
        val rootCmd = "exec su 2000 -c ${shellQuote(inner)}"

        val proc = runCatching {
            ProcessBuilder("su", "-c", rootCmd)
                .redirectErrorStream(false)
                .start()
        }.onFailure { err ->
            Log.w(TAG, "Failed starting su process for RootClipboardDaemon: ${err.message}")
        }.getOrNull() ?: return -1

        synchronized(procLock) {
            currentProcess = proc
        }

        val errDrain = scope.launch {
            runCatching {
                proc.errorStream.bufferedReader(StandardCharsets.UTF_8).useLines { lines ->
                    lines.forEach { errLine ->
                        if (errLine.isNotBlank()) {
                            Log.w(TAG, "daemon stderr: $errLine")
                        }
                    }
                }
            }
        }

        return try {
            proc.inputStream.bufferedReader(StandardCharsets.UTF_8).use { reader ->
                while (coroutineContext.isActive) {
                    val line = reader.readLine() ?: break
                    when (val ev = parseDaemonLine(line)) {
                        is DaemonEvent.Ready -> {
                            isDaemonReady = true
                            Log.i(TAG, "RootClipboardDaemon ready (uid=${ev.uid})")
                        }
                        is DaemonEvent.Clip -> {
                            lastEmittedImageSha256 = ""
                            onTextCaptured(ev.text, ev.sourcePkg)
                        }
                        is DaemonEvent.ImageUri -> {
                            scope.launch(Dispatchers.IO) {
                                handleImageUriEvent(ev)
                            }
                        }
                        is DaemonEvent.Skipped -> {
                            Log.d(TAG, "Skipped clip (${ev.reason}) from ${ev.sourcePkg}")
                        }
                        is DaemonEvent.Error -> {
                            Log.w(TAG, "RootClipboardDaemon error: ${ev.message}")
                        }
                        null -> Unit
                    }
                }
            }
            runCatching { proc.waitFor() }.getOrDefault(-1)
        } catch (t: Throwable) {
            Log.w(TAG, "RootClipboardDaemon read error: ${t.message}")
            -1
        } finally {
            errDrain.cancel()
            synchronized(procLock) {
                if (currentProcess === proc) {
                    currentProcess = null
                }
            }
            runCatching { proc.outputStream.close() }
            runCatching { proc.destroy() }
        }
    }

    private fun handleImageUriEvent(ev: DaemonEvent.ImageUri) {
        if (ev.sourcePkg.equals(context.packageName, ignoreCase = true)) return
        val selfPrefix = "content://${context.packageName}.fileprovider/"
        if (ev.uri.startsWith(selfPrefix, ignoreCase = true)) return

        val bytes = readUriBytesAsRoot(ev.uri) ?: return
        val detected = detectImageFormat(bytes, ev.mime) ?: run {
            Log.d(TAG, "Ignored non-image clipboard URI ${ev.uri}")
            return
        }
        val (mime, ext) = detected
        val sha = sha256Hex(bytes)
        if (sha == lastEmittedImageSha256) return
        lastEmittedImageSha256 = sha
        onImageCaptured(bytes, mime, "clipboard.$ext", ev.sourcePkg)
    }

    private fun readUriBytesAsRoot(uriString: String): ByteArray? {
        val parsed = runCatching { Uri.parse(uriString) }.getOrNull() ?: return null
        val scheme = parsed.scheme?.lowercase(Locale.US).orEmpty()
        if (scheme == "file") {
            val path = parsed.path ?: return null
            val file = File(path)
            if (file.isFile && file.canRead()) {
                if (file.length() > MAX_IMAGE_BYTES) return null
                return runCatching {
                    FileInputStream(file).use { input ->
                        readStreamBounded(input, MAX_IMAGE_BYTES)
                    }
                }.getOrNull()
            }
            return runSuStdoutCommand("/system/bin/cat ${shellQuote(path)}")
        }
        if (scheme != "content") return null
        return runSuStdoutCommand("/system/bin/content read --user 0 --uri ${shellQuote(uriString)}")
    }

    private fun runSuStdoutCommand(command: String): ByteArray? {
        return runCatching {
            val proc = ProcessBuilder("su", "-c", command)
                .redirectErrorStream(false)
                .start()
            val errBuf = StringBuilder()
            val errThread = thread(isDaemon = true, name = "SnapBeamSuErr") {
                runCatching {
                    proc.errorStream.bufferedReader(StandardCharsets.UTF_8).use { reader ->
                        val text = reader.readText().trim()
                        if (text.isNotEmpty() && errBuf.length < 512) {
                            errBuf.append(text.take(512))
                        }
                    }
                }
            }

            val data = proc.inputStream.use { input ->
                readStreamBounded(input, MAX_IMAGE_BYTES)
            }
            if (data == null) {
                proc.destroyForcibly()
                runCatching { errThread.join(300) }
                return@runCatching null
            }

            val finished = proc.waitFor(SU_READ_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                Log.w(TAG, "Root URI read timed out")
                return@runCatching null
            }
            runCatching { errThread.join(300) }

            if (proc.exitValue() != 0) {
                if (errBuf.isNotEmpty()) {
                    Log.w(TAG, "Root URI read failed (exit=${proc.exitValue()}): $errBuf")
                }
                return@runCatching null
            }
            data.takeIf { it.isNotEmpty() }
        }.onFailure { err ->
            Log.w(TAG, "runSuStdoutCommand error: ${err.message}")
        }.getOrNull()
    }

    private fun readStreamBounded(input: java.io.InputStream, maxBytes: Int): ByteArray? {
        val baos = ByteArrayOutputStream()
        val buf = ByteArray(32 * 1024)
        var total = 0
        while (true) {
            val n = input.read(buf)
            if (n <= 0) break
            total += n
            if (total > maxBytes) return null
            baos.write(buf, 0, n)
        }
        return baos.toByteArray()
    }

    private fun terminateCurrentProcess() {
        val proc = synchronized(procLock) {
            val p = currentProcess
            currentProcess = null
            p
        } ?: return

        runCatching { proc.outputStream.close() }
        runCatching { proc.destroy() }
        runCatching { proc.destroyForcibly() }
    }

    private fun shellQuote(value: String): String {
        return "'${value.replace("'", "'\\''")}'"
    }

    private fun sha256Hex(data: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(data)
        return digest.joinToString("") { "%02x".format(it) }
    }

    companion object {
        private const val TAG = "RootClipboardMonitor"
        private const val INITIAL_BACKOFF_MS = 2_000L
        private const val MAX_BACKOFF_MS = 30_000L
        private const val STABLE_SESSION_MS = 30_000L
        private const val MAX_FAILURES = 3
        private const val SU_READ_TIMEOUT_SECONDS = 10L
        internal const val MAX_IMAGE_BYTES = 20 * 1024 * 1024

        internal fun parseDaemonLine(line: String): DaemonEvent? {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || !trimmed.startsWith("{")) return null
            return runCatching {
                val obj = JSONObject(trimmed)
                when (obj.optString("type")) {
                    "ready" -> DaemonEvent.Ready(uid = obj.optInt("uid", -1))
                    "clip" -> {
                        val b64 = obj.optString("text_b64", "")
                        if (b64.isEmpty()) return@runCatching null
                        val bytes = Base64.getDecoder().decode(b64)
                        val text = String(bytes, StandardCharsets.UTF_8)
                        if (text.isBlank()) return@runCatching null
                        DaemonEvent.Clip(
                            text = text,
                            sourcePkg = obj.optString("source_pkg", ""),
                        )
                    }
                    "image_uri" -> {
                        val uri = obj.optString("uri", "")
                        if (uri.isEmpty()) return@runCatching null
                        DaemonEvent.ImageUri(
                            uri = uri,
                            mime = obj.optString("mime", ""),
                            sourcePkg = obj.optString("source_pkg", ""),
                        )
                    }
                    "skip" -> DaemonEvent.Skipped(
                        reason = obj.optString("reason", ""),
                        sourcePkg = obj.optString("source_pkg", ""),
                    )
                    "error" -> DaemonEvent.Error(
                        message = obj.optString("message", "unknown"),
                    )
                    else -> null
                }
            }.getOrNull()
        }

        internal fun detectImageFormat(bytes: ByteArray, hintMime: String?): Pair<String, String>? {
            if (bytes.size >= 8 &&
                bytes[0] == 0x89.toByte() &&
                bytes[1] == 0x50.toByte() &&
                bytes[2] == 0x4E.toByte() &&
                bytes[3] == 0x47.toByte() &&
                bytes[4] == 0x0D.toByte() &&
                bytes[5] == 0x0A.toByte() &&
                bytes[6] == 0x1A.toByte() &&
                bytes[7] == 0x0A.toByte()
            ) {
                return "image/png" to "png"
            }
            if (bytes.size >= 3 &&
                bytes[0] == 0xFF.toByte() &&
                bytes[1] == 0xD8.toByte() &&
                bytes[2] == 0xFF.toByte()
            ) {
                return "image/jpeg" to "jpg"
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
                return "image/webp" to "webp"
            }
            if (bytes.size >= 6 &&
                bytes[0] == 'G'.code.toByte() &&
                bytes[1] == 'I'.code.toByte() &&
                bytes[2] == 'F'.code.toByte() &&
                bytes[3] == '8'.code.toByte()
            ) {
                return "image/gif" to "gif"
            }
            if (bytes.size >= 2 &&
                bytes[0] == 'B'.code.toByte() &&
                bytes[1] == 'M'.code.toByte()
            ) {
                return "image/bmp" to "bmp"
            }
            if (bytes.size >= 12 &&
                bytes[4] == 'f'.code.toByte() &&
                bytes[5] == 't'.code.toByte() &&
                bytes[6] == 'y'.code.toByte() &&
                bytes[7] == 'p'.code.toByte()
            ) {
                val brand = String(bytes, 8, 4, StandardCharsets.US_ASCII).lowercase(Locale.US)
                return when (brand) {
                    "avif", "avis" -> "image/avif" to "avif"
                    "heic", "heix", "hevc", "mif1", "msf1" -> "image/heif" to "heic"
                    else -> if (hintMime?.startsWith("image/", ignoreCase = true) == true) {
                        hintMime.lowercase(Locale.US) to "img"
                    } else {
                        null
                    }
                }
            }
            return null
        }
    }
}
