package dev.finall.snapbeam.ui

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.finall.snapbeam.SnapBeamApp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import top.yukonga.miuix.kmp.basic.BasicComponent
import top.yukonga.miuix.kmp.basic.Button
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.preference.SwitchPreference
import top.yukonga.miuix.kmp.theme.ColorSchemeMode
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.ThemeController

class ShareReceiverActivity : ComponentActivity() {

    private sealed interface SharedPayload {
        data class Text(val value: String, val originApp: String) : SharedPayload
        data class Image(val uri: Uri, val mime: String, val filename: String, val originApp: String) : SharedPayload
        data object Unsupported : SharedPayload
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val app = SnapBeamApp.from(this)
        val payload = parseIntent(intent)

        setContent {
            val dark = isSystemInDarkTheme()
            val theme = remember(dark) {
                ThemeController(colorSchemeMode = if (dark) ColorSchemeMode.Dark else ColorSchemeMode.Light)
            }
            val state by app.identityStore.stateFlow.collectAsState()
            val scope = rememberCoroutineScope()

            var burnAfterRead by remember { mutableStateOf(false) }
            var sending by remember { mutableStateOf(false) }
            var statusMessage by remember { mutableStateOf<String?>(null) }

            MiuixTheme(controller = theme) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Color(0x66000000))
                        .clickable(
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                        ) {
                            if (!sending) finish()
                        },
                    contentAlignment = Alignment.BottomCenter,
                ) {
                    Card(
                        modifier = Modifier
                            .fillMaxWidth()
                            .navigationBarsPadding()
                            .padding(16.dp)
                            .clickable(
                                interactionSource = remember { MutableInteractionSource() },
                                indication = null,
                            ) {},
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Text(
                                text = "推送到 SnapBeam",
                                fontSize = 18.sp,
                                fontWeight = FontWeight.Bold,
                            )

                            when (payload) {
                                is SharedPayload.Text -> {
                                    BasicComponent(
                                        title = "分享文本（${payload.originApp.ifBlank { "系统分享" }}）",
                                        summary = payload.value.take(200),
                                    )
                                }
                                is SharedPayload.Image -> {
                                    BasicComponent(
                                        title = payload.filename,
                                        summary = "图片 · ${payload.mime}",
                                    )
                                }
                                SharedPayload.Unsupported -> {
                                    Text(
                                        text = "暂不支持该分享数据类型。",
                                        fontSize = 14.sp,
                                        color = MiuixTheme.colorScheme.error,
                                    )
                                }
                            }

                            if (!state.isVaultJoined) {
                                Text(
                                    text = "尚未加入或创建加密空间，请先打开 SnapBeam 完成配对。",
                                    fontSize = 13.sp,
                                    color = MiuixTheme.colorScheme.error,
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    Button(
                                        onClick = { finish() },
                                        modifier = Modifier.weight(1f),
                                    ) {
                                        Text(
                                            text = "关闭",
                                            maxLines = 1,
                                            style = MiuixTheme.textStyles.button,
                                            fontWeight = FontWeight.Medium,
                                        )
                                    }
                                    Button(
                                        onClick = {
                                            startActivity(
                                                Intent(this@ShareReceiverActivity, MainActivity::class.java).apply {
                                                    putExtra(MainActivity.EXTRA_INITIAL_TAB, 1)
                                                },
                                            )
                                            finish()
                                        },
                                        modifier = Modifier.weight(1f),
                                        colors = ButtonDefaults.buttonColorsPrimary(),
                                    ) {
                                        Text(
                                            text = "前往配对",
                                            maxLines = 1,
                                            style = MiuixTheme.textStyles.button,
                                            fontWeight = FontWeight.Medium,
                                        )
                                    }
                                }
                            } else if (payload != SharedPayload.Unsupported) {
                                SwitchPreference(
                                    checked = burnAfterRead,
                                    onCheckedChange = { burnAfterRead = it },
                                    title = "阅后即焚",
                                    summary = "接收端读取后自动销毁服务端密文",
                                )

                                if (!statusMessage.isNullOrBlank()) {
                                    Text(
                                        text = statusMessage.orEmpty(),
                                        fontSize = 13.sp,
                                        color = MiuixTheme.colorScheme.primary,
                                    )
                                }

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    Button(
                                        onClick = { if (!sending) finish() },
                                        modifier = Modifier.weight(1f),
                                        enabled = !sending,
                                    ) {
                                        Text(
                                            text = "取消",
                                            maxLines = 1,
                                            style = MiuixTheme.textStyles.button,
                                            fontWeight = FontWeight.Medium,
                                        )
                                    }
                                    Button(
                                        onClick = {
                                            if (sending) return@Button
                                            sending = true
                                            statusMessage = "正在端到端加密并上传…"
                                            scope.launch {
                                                val result = runCatching {
                                                    withContext(Dispatchers.IO) {
                                                        when (payload) {
                                                            is SharedPayload.Text -> {
                                                                app.syncEngine.sendText(
                                                                    text = payload.value,
                                                                    originApp = payload.originApp,
                                                                    route = "clipboard",
                                                                    burnAfterRead = burnAfterRead,
                                                                )
                                                            }
                                                            is SharedPayload.Image -> {
                                                                val bytes = contentResolver.openInputStream(payload.uri)?.use {
                                                                    it.readBytes()
                                                                } ?: error("无法读取分享图片")
                                                                app.syncEngine.sendImage(
                                                                    imageBytes = bytes,
                                                                    mime = payload.mime,
                                                                    filename = payload.filename,
                                                                    originApp = payload.originApp,
                                                                    route = "inbox",
                                                                    burnAfterRead = burnAfterRead,
                                                                    localImageUri = payload.uri.toString(),
                                                                )
                                                            }
                                                            SharedPayload.Unsupported -> Unit
                                                        }
                                                    }
                                                }
                                                sending = false
                                                result.onSuccess {
                                                    statusMessage = "已安全推送到所有设备"
                                                    delay(500L)
                                                    finish()
                                                }.onFailure { err ->
                                                    statusMessage = "推送失败：${err.message}"
                                                }
                                            }
                                        },
                                        modifier = Modifier.weight(1f),
                                        enabled = !sending,
                                        colors = ButtonDefaults.buttonColorsPrimary(),
                                    ) {
                                        Text(
                                            text = if (sending) "推送中…" else "立即推送",
                                            maxLines = 1,
                                            style = MiuixTheme.textStyles.button,
                                            fontWeight = FontWeight.Medium,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private fun parseIntent(intent: Intent?): SharedPayload {
        if (intent == null || intent.action != Intent.ACTION_SEND) return SharedPayload.Unsupported
        val origin = referrer?.host ?: callingPackage.orEmpty()
        val type = intent.type.orEmpty()
        if (type.startsWith("text/")) {
            val text = intent.getStringExtra(Intent.EXTRA_TEXT).orEmpty()
            if (text.isNotBlank()) return SharedPayload.Text(text, origin)
        }
        if (type.startsWith("image/")) {
            val streamUri: Uri? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(Intent.EXTRA_STREAM)
            }
            if (streamUri != null) {
                val mime = contentResolver.getType(streamUri) ?: type
                val filename = queryDisplayName(streamUri) ?: "shared_${System.currentTimeMillis()}.png"
                return SharedPayload.Image(streamUri, mime, filename, origin)
            }
        }
        return SharedPayload.Unsupported
    }

    private fun queryDisplayName(uri: Uri): String? {
        return runCatching {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) c.getString(idx) else null
                } else {
                    null
                }
            }
        }.getOrNull()
    }
}
