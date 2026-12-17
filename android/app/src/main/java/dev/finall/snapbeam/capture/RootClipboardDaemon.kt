package dev.finall.snapbeam.capture

import android.content.ClipData
import android.net.Uri
import android.os.Binder
import android.os.IBinder
import android.os.IInterface
import android.os.Looper
import android.os.Parcel
import android.os.Process
import org.json.JSONObject
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import java.net.URLConnection
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * Standalone binder daemon executed via `su 2000` (`com.android.shell`) with `READ_CLIPBOARD_IN_BACKGROUND`.
 * Subscribes to system `IClipboard` and emits newline-delimited JSON events (`clip` / `image_uri`) to stdout.
 */
object RootClipboardDaemon {

    private const val LISTENER_DESCRIPTOR = "android.content.IOnPrimaryClipChangedListener"
    private const val CALLING_PKG = "com.android.shell"
    private const val MAX_TEXT_BYTES = 512 * 1024

    @Volatile
    private var lastClipSha256: String = ""

    @Volatile
    private var ignorePkg: String = ""

    private val workerExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "SnapBeamClipWorker").apply { isDaemon = true }
    }

    @JvmStatic
    fun main(args: Array<String>) {
        val onceMode = args.contains("--once")
        ignorePkg = parseFlagValue(args, "--ignore-pkg").orEmpty()

        if (!onceMode) {
            startParentStdinWatchdog()
        }

        runCatching {
            if (Looper.getMainLooper() == null) {
                @Suppress("DEPRECATION")
                Looper.prepareMainLooper()
            }
        }

        val clipboardService = resolveClipboardService()
        if (clipboardService == null) {
            emitJson(
                JSONObject().apply {
                    put("type", "error")
                    put("message", "Failed to bind android.content.IClipboard")
                },
            )
            System.exit(2)
            return
        }

        if (onceMode) {
            val (clip, sourcePkg) = fetchPrimaryClipAndSource(clipboardService)
            handleClipSnapshot(clip, sourcePkg, emitSkipAlways = true)
            return
        }

        val registered = registerPrimaryClipListener(clipboardService) {
            workerExecutor.execute {
                runCatching {
                    val (clip, sourcePkg) = fetchPrimaryClipAndSource(clipboardService)
                    handleClipSnapshot(clip, sourcePkg, emitSkipAlways = false)
                }.onFailure { err ->
                    emitError("clip worker failed: ${err.javaClass.simpleName}: ${err.message}")
                }
            }
        }

        if (!registered) {
            emitJson(
                JSONObject().apply {
                    put("type", "error")
                    put("message", "Failed to register IOnPrimaryClipChangedListener")
                },
            )
            System.exit(3)
            return
        }

        emitJson(
            JSONObject().apply {
                put("type", "ready")
                put("uid", Process.myUid())
            },
        )

        val keepAlive = CountDownLatch(1)
        keepAlive.await()
    }

    private fun parseFlagValue(args: Array<String>, flag: String): String? {
        val idx = args.indexOf(flag)
        if (idx >= 0 && idx + 1 < args.size) {
            return args[idx + 1].trim().takeIf { it.isNotEmpty() }
        }
        return null
    }

    private fun startParentStdinWatchdog() {
        thread(isDaemon = true, name = "SnapBeamStdinWatchdog") {
            runCatching {
                val buf = ByteArray(64)
                while (true) {
                    val n = System.`in`.read(buf)
                    if (n < 0) break
                }
            }
            System.exit(0)
        }
    }

    private fun resolveClipboardService(): Any? {
        return runCatching {
            val smClass = Class.forName("android.os.ServiceManager")
            val getService = smClass.getMethod("getService", String::class.java)
            val binder = getService.invoke(null, "clipboard") as? IBinder ?: return@runCatching null
            val stubClass = Class.forName("android.content.IClipboard\$Stub")
            val asInterface = stubClass.getMethod("asInterface", IBinder::class.java)
            asInterface.invoke(null, binder)
        }.onFailure { err ->
            emitError("resolveClipboardService failed: ${err.javaClass.simpleName}: ${err.message}")
        }.getOrNull()
    }

    private fun registerPrimaryClipListener(
        clipboardService: Any,
        onChanged: () -> Unit,
    ): Boolean {
        return runCatching {
            val listenerClass = Class.forName(LISTENER_DESCRIPTOR)
            var proxyRef: Any? = null

            val binder = object : Binder() {
                override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
                    return when (code) {
                        INTERFACE_TRANSACTION -> {
                            reply?.writeString(LISTENER_DESCRIPTOR)
                            true
                        }
                        FIRST_CALL_TRANSACTION -> {
                            data.enforceInterface(LISTENER_DESCRIPTOR)
                            runCatching { onChanged() }.onFailure { err ->
                                emitError("onClipChanged callback failed: ${err.javaClass.simpleName}: ${err.message}")
                            }
                            true
                        }
                        else -> super.onTransact(code, data, reply, flags)
                    }
                }
            }

            val handler = InvocationHandler { proxy, method, methodArgs ->
                when (method.name) {
                    "asBinder" -> binder
                    "dispatchPrimaryClipChanged" -> {
                        runCatching { onChanged() }
                        null
                    }
                    "equals" -> proxy === methodArgs?.firstOrNull()
                    "hashCode" -> System.identityHashCode(proxy)
                    "toString" -> "SnapBeamRootClipboardListener"
                    else -> null
                }
            }

            val proxy = Proxy.newProxyInstance(
                listenerClass.classLoader,
                arrayOf(listenerClass),
                handler,
            )
            proxyRef = proxy
            if (proxy is IInterface) {
                binder.attachInterface(proxy, LISTENER_DESCRIPTOR)
            }

            invokeClipboardMethod(
                service = clipboardService,
                methodName = "addPrimaryClipChangedListener",
                listenerClass = listenerClass,
                listenerProxy = proxyRef,
            )
            true
        }.onFailure { err ->
            val cause = err.cause ?: err
            emitError("registerPrimaryClipListener failed: ${cause.javaClass.simpleName}: ${cause.message}")
        }.getOrDefault(false)
    }

    private fun fetchPrimaryClipAndSource(clipboardService: Any): Pair<ClipData?, String> {
        val clip = runCatching {
            invokeClipboardMethod(
                service = clipboardService,
                methodName = "getPrimaryClip",
                listenerClass = null,
                listenerProxy = null,
            ) as? ClipData
        }.onFailure { err ->
            val cause = err.cause ?: err
            emitError("getPrimaryClip failed: ${cause.javaClass.simpleName}: ${cause.message}")
        }.getOrNull()

        val sourcePkg = runCatching {
            (invokeClipboardMethod(
                service = clipboardService,
                methodName = "getPrimaryClipSource",
                listenerClass = null,
                listenerProxy = null,
            ) as? String).orEmpty()
        }.getOrDefault("")

        return clip to sourcePkg
    }

    private fun invokeClipboardMethod(
        service: Any,
        methodName: String,
        listenerClass: Class<*>?,
        listenerProxy: Any?,
    ): Any? {
        val candidates = service.javaClass.methods.filter { it.name == methodName }
        require(candidates.isNotEmpty()) { "Missing method $methodName on ${service.javaClass.name}" }

        var lastError: Throwable? = null
        for (method in candidates) {
            val args = buildArgsForMethod(method, listenerClass, listenerProxy) ?: continue
            try {
                method.isAccessible = true
                return method.invoke(service, *args)
            } catch (t: Throwable) {
                lastError = t.cause ?: t
            }
        }
        throw lastError ?: IllegalStateException("No compatible overload matched for $methodName")
    }

    private fun buildArgsForMethod(
        method: Method,
        listenerClass: Class<*>?,
        listenerProxy: Any?,
    ): Array<Any?>? {
        val paramTypes = method.parameterTypes
        val args = arrayOfNulls<Any?>(paramTypes.size)
        var usedCallingPkg = false
        for (i in paramTypes.indices) {
            val pt = paramTypes[i]
            args[i] = when {
                listenerClass != null && listenerClass.isAssignableFrom(pt) -> listenerProxy
                pt == String::class.java -> {
                    if (!usedCallingPkg) {
                        usedCallingPkg = true
                        CALLING_PKG
                    } else {
                        null
                    }
                }
                pt == Int::class.javaPrimitiveType || pt == Int::class.javaObjectType -> 0
                pt == Long::class.javaPrimitiveType || pt == Long::class.javaObjectType -> 0L
                pt == Boolean::class.javaPrimitiveType || pt == Boolean::class.javaObjectType -> false
                else -> return null
            }
        }
        return args
    }

    private fun handleClipSnapshot(clip: ClipData?, sourcePkg: String, emitSkipAlways: Boolean) {
        if (clip == null || clip.itemCount <= 0) {
            if (emitSkipAlways) emitSkip("empty", sourcePkg)
            return
        }

        if (PrivacyFilter.isClipboardSensitive(clip)) {
            emitSkip("sensitive", sourcePkg)
            return
        }

        if (!emitSkipAlways && ignorePkg.isNotEmpty() && sourcePkg.equals(ignorePkg, ignoreCase = true)) {
            return
        }

        val firstItem = clip.getItemAt(0)
        val uri = firstItem.uri
        if (uri != null) {
            if (!emitSkipAlways && ignorePkg.isNotEmpty() &&
                uri.authority.equals("$ignorePkg.fileprovider", ignoreCase = true)
            ) {
                return
            }

            val desc = clip.description
            val clipImageMime = (0 until desc.mimeTypeCount)
                .map { desc.getMimeType(it) }
                .firstOrNull { it.startsWith("image/", ignoreCase = true) }

            val scheme = uri.scheme?.lowercase(Locale.US).orEmpty()
            val textEmpty = firstItem.text.isNullOrBlank()
            val isContentOrFile = scheme == "content" || scheme == "file"
            val resolvedMime = if (clipImageMime == null && textEmpty && isContentOrFile) {
                resolveUriMime(uri)
            } else {
                null
            }

            if (clipImageMime != null || resolvedMime != null || (textEmpty && isContentOrFile)) {
                lastClipSha256 = ""
                emitJson(
                    JSONObject().apply {
                        put("type", "image_uri")
                        put("uri", uri.toString())
                        put("mime", (clipImageMime ?: resolvedMime).orEmpty())
                        put("source_pkg", sourcePkg)
                    },
                )
                return
            }
        }

        val text = firstItem.text?.toString()
        if (text.isNullOrBlank()) {
            if (emitSkipAlways) emitSkip("non_text", sourcePkg)
            return
        }

        val bytes = text.toByteArray(StandardCharsets.UTF_8)
        if (bytes.size > MAX_TEXT_BYTES) {
            emitSkip("too_large", sourcePkg)
            return
        }

        val sha = sha256Hex(bytes)
        if (!emitSkipAlways && sha == lastClipSha256) {
            return
        }
        lastClipSha256 = sha

        val b64 = Base64.getEncoder().encodeToString(bytes)
        emitJson(
            JSONObject().apply {
                put("type", "clip")
                put("text_b64", b64)
                put("source_pkg", sourcePkg)
                put("sha256", sha)
            },
        )
    }

    private fun resolveUriMime(uri: Uri): String? {
        val scheme = uri.scheme?.lowercase(Locale.US).orEmpty()
        if (scheme == "file") {
            return uri.path?.let { URLConnection.guessContentTypeFromName(it) }
                ?.takeIf { it.startsWith("image/", ignoreCase = true) }
        }
        if (scheme != "content") return null
        return runCatching {
            val proc = ProcessBuilder("/system/bin/content", "gettype", "--user", "0", "--uri", uri.toString())
                .redirectErrorStream(true)
                .start()
            val finished = proc.waitFor(4, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                return@runCatching null
            }
            if (proc.exitValue() != 0) return@runCatching null
            val raw = proc.inputStream.bufferedReader(StandardCharsets.UTF_8).readText().trim()
            val clean = raw.removePrefix("Result:").trim()
            clean.takeIf { it.startsWith("image/", ignoreCase = true) }
        }.getOrNull()
    }

    private fun emitSkip(reason: String, sourcePkg: String) {
        emitJson(
            JSONObject().apply {
                put("type", "skip")
                put("reason", reason)
                put("source_pkg", sourcePkg)
            },
        )
    }

    private fun emitError(message: String) {
        emitJson(
            JSONObject().apply {
                put("type", "error")
                put("message", message)
            },
        )
    }

    @Synchronized
    private fun emitJson(obj: JSONObject) {
        println(obj.toString())
        System.out.flush()
    }

    private fun sha256Hex(data: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(data)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            sb.append(String.format("%02x", b))
        }
        return sb.toString()
    }
}
