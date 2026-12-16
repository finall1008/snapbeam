package dev.finall.snapbeam.capture

import android.content.Context
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlin.coroutines.coroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.util.Base64

class RootClipboardMonitor(
    private val context: Context,
    private val onClipCaptured: (text: String, sourcePkg: String) -> Unit,
) {
    sealed interface DaemonEvent {
        data class Ready(val uid: Int) : DaemonEvent
        data class Clip(val text: String, val sourcePkg: String) : DaemonEvent
        data class Skipped(val reason: String, val sourcePkg: String) : DaemonEvent
        data class Error(val message: String) : DaemonEvent
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val procLock = Any()

    private var loopJob: Job? = null
    private var currentProcess: Process? = null

    @Volatile
    var isDaemonReady: Boolean = false
        private set

    fun start() {
        if (loopJob?.isActive == true) return
        loopJob = scope.launch {
            var failures = 0
            var backoffMs = INITIAL_BACKOFF_MS
            while (isActive && failures < MAX_FAILURES) {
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
                        Log.w(TAG, "Disabling RootClipboardDaemon after repeated early exits")
                        break
                    }
                    delay(backoffMs)
                    backoffMs = (backoffMs * 2).coerceAtMost(MAX_BACKOFF_MS)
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
        val inner = "CLASSPATH=${shellQuote(apkPath)} /system/bin/app_process64 / dev.finall.snapbeam.capture.RootClipboardDaemon"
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
                            onClipCaptured(ev.text, ev.sourcePkg)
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

    companion object {
        private const val TAG = "RootClipboardMonitor"
        private const val INITIAL_BACKOFF_MS = 2_000L
        private const val MAX_BACKOFF_MS = 15_000L
        private const val STABLE_SESSION_MS = 30_000L
        private const val MAX_FAILURES = 3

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
    }
}
