package dev.finall.snapbeam.overlay

import android.content.Context
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.Log
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.TextView
import dev.finall.snapbeam.capture.LocalDeleteResult
import dev.finall.snapbeam.capture.RootHelper
import dev.finall.snapbeam.capture.ScreenshotCapture
import dev.finall.snapbeam.net.SyncEngine
import dev.finall.snapbeam.storage.IdentityStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class SnapCapsuleManager(
    private val context: Context,
    private val store: IdentityStore,
    private val syncEngine: SyncEngine,
) {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val windowManager: WindowManager by lazy {
        context.getSystemService(WindowManager::class.java)
    }

    private var currentView: View? = null
    private var countdownJob: Job? = null

    fun canShowOverlay(): Boolean = Settings.canDrawOverlays(context)

    fun showCaptureCapsule(capture: ScreenshotCapture): Boolean {
        if (!canShowOverlay()) return false
        var added = false
        val latch = java.util.concurrent.CountDownLatch(1)
        if (Looper.myLooper() == Looper.getMainLooper()) {
            added = showCaptureCapsuleOnMain(capture)
            latch.countDown()
        } else {
            mainHandler.post {
                added = showCaptureCapsuleOnMain(capture)
                latch.countDown()
            }
            runCatching { latch.await(1, java.util.concurrent.TimeUnit.SECONDS) }
        }
        return added
    }

    fun showAutoSyncFeedbackAndUpload(capture: ScreenshotCapture) {
        scope.launch {
            if (canShowOverlay()) {
                showStatusCapsuleOnMain("⚡ 正在加密同步截图…", autoDismissMs = 2500L)
            }
            val ok = withContext(Dispatchers.IO) {
                runCatching {
                    syncEngine.sendImage(
                        imageBytes = capture.bytes,
                        mime = capture.mimeType,
                        filename = capture.displayName,
                        originApp = capture.originApp,
                        route = "inbox",
                        burnAfterRead = false,
                        localImageUri = capture.uri.toString(),
                    )
                    true
                }.getOrElse { err ->
                    Log.w(TAG, "Auto screenshot upload failed: ${err.message}")
                    false
                }
            }
            if (canShowOverlay()) {
                showStatusCapsuleOnMain(
                    text = if (ok) "✓ 已加密推往 Mac" else "✕ 同步失败",
                    autoDismissMs = 1500L,
                )
            }
        }
    }

    fun uploadCapture(capture: ScreenshotCapture, burnAfterRead: Boolean) {
        scope.launch {
            if (canShowOverlay()) {
                showStatusCapsuleOnMain(
                    text = if (burnAfterRead) "🔥 正在焚毁推送…" else "⚡ 正在推往 Mac…",
                    autoDismissMs = 3000L,
                )
            }
            var localDeleteResult: LocalDeleteResult? = null
            val ok = withContext(Dispatchers.IO) {
                runCatching {
                    syncEngine.sendImage(
                        imageBytes = capture.bytes,
                        mime = capture.mimeType,
                        filename = capture.displayName,
                        originApp = capture.originApp,
                        route = "inbox",
                        burnAfterRead = burnAfterRead,
                        localImageUri = if (burnAfterRead) "" else capture.uri.toString(),
                    )
                    if (burnAfterRead) {
                        localDeleteResult = RootHelper.deleteMediaQuietly(
                            context = context,
                            uri = capture.uri,
                            rootEnhance = store.current.rootEnhance,
                        )
                    }
                    true
                }.getOrElse { err ->
                    Log.w(TAG, "Upload capture failed: ${err.message}")
                    false
                }
            }
            if (canShowOverlay()) {
                showStatusCapsuleOnMain(
                    text = when {
                        !ok -> "✕ 推送失败"
                        burnAfterRead -> when (localDeleteResult) {
                            LocalDeleteResult.DELETED -> "🔥 已焚毁并清理本地"
                            LocalDeleteResult.PENDING_USER_CONFIRM -> "🔥 云端已焚 · 请确认删本地"
                            else -> "🔥 云端已焚 · 本地删除失败"
                        }
                        else -> "✓ 已推往 Mac"
                    },
                    autoDismissMs = 1800L,
                )
            }
        }
    }

    fun dismissImmediate() {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            dismissOnMain()
        } else {
            mainHandler.post { dismissOnMain() }
        }
    }

    private fun showCaptureCapsuleOnMain(capture: ScreenshotCapture): Boolean {
        if (!canShowOverlay()) return false
        dismissOnMain()

        val container = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(12), dp(12), dp(12), dp(10))
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dpF(24)
                setColor(Color.parseColor("#F0111827"))
                setStroke(dp(1), Color.parseColor("#6638BDF8"))
            }
            elevation = dpF(12)
        }

        val timerLabel = TextView(context).apply {
            text = "⚡ 截图 3s"
            setTextColor(Color.parseColor("#BAE6FD"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, dp(6))
        }

        val pushButton = buildCapsuleActionButton(
            label = "推 Mac",
            bgColor = Color.parseColor("#38BDF8"),
            textColor = Color.parseColor("#0F172A"),
        ) {
            uploadCapture(capture, burnAfterRead = false)
        }

        val burnButton = buildCapsuleActionButton(
            label = "焚毁推",
            bgColor = Color.parseColor("#EF4444"),
            textColor = Color.WHITE,
        ) {
            uploadCapture(capture, burnAfterRead = true)
        }

        val closeButton = buildCapsuleActionButton(
            label = "× 忽略",
            bgColor = Color.parseColor("#26FFFFFF"),
            textColor = Color.parseColor("#E2E8F0"),
        ) {
            dismissOnMain()
        }

        container.addView(timerLabel)
        container.addView(
            pushButton,
            LinearLayout.LayoutParams(dp(84), dp(34)).apply {
                bottomMargin = dp(6)
            },
        )
        container.addView(
            burnButton,
            LinearLayout.LayoutParams(dp(84), dp(34)).apply {
                bottomMargin = dp(6)
            },
        )
        container.addView(
            closeButton,
            LinearLayout.LayoutParams(dp(84), dp(30)),
        )

        val params = createOverlayLayoutParams()
        val added = runCatching {
            windowManager.addView(container, params)
            true
        }.onFailure { err ->
            Log.w(TAG, "addView overlay failed cleanly: ${err.message}")
        }.getOrDefault(false)

        if (!added) return false

        currentView = container
        container.alpha = 0f
        container.translationX = dpF(40)
        container.animate().alpha(1f).translationX(0f).setDuration(180L).start()

        countdownJob = scope.launch {
            for (sec in 3 downTo 1) {
                timerLabel.text = "⚡ 截图 ${sec}s"
                delay(1000L)
            }
            dismissOnMain()
        }
        return true
    }

    private fun showStatusCapsuleOnMain(text: String, autoDismissMs: Long) {
        if (!canShowOverlay()) return
        dismissOnMain()

        val pill = TextView(context).apply {
            this.text = text
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            setPadding(dp(14), dp(9), dp(14), dp(9))
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dpF(20)
                setColor(Color.parseColor("#F00F172A"))
                setStroke(dp(1), Color.parseColor("#6638BDF8"))
            }
            elevation = dpF(10)
        }

        val added = runCatching {
            windowManager.addView(pill, createOverlayLayoutParams())
            true
        }.getOrDefault(false)
        if (!added) return

        currentView = pill
        countdownJob = scope.launch {
            delay(autoDismissMs)
            dismissOnMain()
        }
    }

    private fun buildCapsuleActionButton(
        label: String,
        bgColor: Int,
        textColor: Int,
        onClick: () -> Unit,
    ): TextView {
        return TextView(context).apply {
            text = label
            setTextColor(textColor)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dpF(16)
                setColor(bgColor)
            }
            setOnClickListener { onClick() }
        }
    }

    private fun createOverlayLayoutParams(): WindowManager.LayoutParams {
        return WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.END or Gravity.CENTER_VERTICAL
            x = dp(10)
            y = -dp(36)
        }
    }

    private fun dismissOnMain() {
        countdownJob?.cancel()
        countdownJob = null
        val view = currentView ?: return
        currentView = null
        runCatching {
            windowManager.removeViewImmediate(view)
        }
    }

    private fun dp(value: Int): Int {
        return TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            context.resources.displayMetrics,
        ).toInt()
    }

    private fun dpF(value: Int): Float {
        return TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            context.resources.displayMetrics,
        )
    }

    companion object {
        private const val TAG = "SnapCapsuleManager"
    }
}
