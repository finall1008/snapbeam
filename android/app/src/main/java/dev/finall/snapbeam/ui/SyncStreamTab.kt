package dev.finall.snapbeam.ui

import android.graphics.BitmapFactory
import android.net.Uri
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.finall.snapbeam.net.ConnectionState
import dev.finall.snapbeam.storage.IdentityState
import dev.finall.snapbeam.storage.SyncHistoryItem
import top.yukonga.miuix.kmp.basic.BasicComponent
import top.yukonga.miuix.kmp.basic.BasicComponentDefaults
import top.yukonga.miuix.kmp.basic.Button
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.ScrollBehavior
import top.yukonga.miuix.kmp.basic.SmallTitle
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.preference.ArrowPreference
import top.yukonga.miuix.kmp.preference.SwitchPreference
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.window.WindowDialog
import java.text.DateFormat
import java.util.Date

data class PermissionStatus(
    val mediaGranted: Boolean,
    val overlayGranted: Boolean,
) {
    val allGranted: Boolean get() = mediaGranted && overlayGranted
}

@Composable
fun SyncStreamTab(
    state: IdentityState,
    connectionState: ConnectionState,
    lastError: String?,
    permissions: PermissionStatus,
    burnAfterRead: Boolean,
    onBurnAfterReadChange: (Boolean) -> Unit,
    onReconnect: () -> Unit,
    onRequestMedia: () -> Unit,
    onRequestOverlay: () -> Unit,
    onPushClipboard: () -> Unit,
    onPickImage: () -> Unit,
    onCopyText: (String) -> Unit,
    onCopyImage: (SyncHistoryItem) -> Unit,
    onDeleteItem: (SyncHistoryItem) -> Unit,
    onGoToPairing: () -> Unit,
    scrollBehavior: ScrollBehavior,
    contentPadding: PaddingValues,
) {
    var activeDetailItem by remember { mutableStateOf<SyncHistoryItem?>(null) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .nestedScroll(scrollBehavior.nestedScrollConnection),
        contentPadding = contentPadding,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            if (state.isVaultJoined) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Button(
                        onClick = onPushClipboard,
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColorsPrimary(),
                    ) {
                        Text(
                            text = "推送剪贴板",
                            maxLines = 1,
                            style = MiuixTheme.textStyles.button,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                    Button(
                        onClick = onPickImage,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(
                            text = "选图发送",
                            maxLines = 1,
                            style = MiuixTheme.textStyles.button,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                }
            } else {
                Button(
                    onClick = onGoToPairing,
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColorsPrimary(),
                ) {
                    Text(
                        text = "连接或创建加密空间",
                        maxLines = 1,
                        style = MiuixTheme.textStyles.button,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                val connSummary = buildString {
                    append(state.deviceName)
                    append(" · ")
                    if (state.vaultId.isNotBlank()) {
                        append("Vault ${state.vaultId.take(8)}…")
                    } else {
                        append("尚未绑定加密空间")
                    }
                    if (!lastError.isNullOrBlank()) {
                        append("\n异常：$lastError")
                    }
                }
                if (state.isVaultJoined) {
                    ArrowPreference(
                        title = connectionState.label,
                        summary = connSummary,
                        endActions = {
                            Text(
                                text = "Epoch ${state.currentEpoch}",
                                fontSize = 13.sp,
                                color = MiuixTheme.colorScheme.onSurfaceVariantActions,
                            )
                        },
                        onClick = onReconnect,
                    )
                } else {
                    ArrowPreference(
                        title = connectionState.label,
                        summary = connSummary,
                        onClick = onGoToPairing,
                    )
                }

                SwitchPreference(
                    checked = burnAfterRead,
                    onCheckedChange = onBurnAfterReadChange,
                    title = "阅后即焚",
                    summary = "对端解密读取后立即销毁服务端密文",
                )
            }
        }

        if (!permissions.allGranted) {
            item {
                SmallTitle(text = "待开启权限")
                Card(modifier = Modifier.fillMaxWidth()) {
                    if (!permissions.mediaGranted) {
                        ArrowPreference(
                            title = "相册读取权限",
                            summary = "监听并识别系统新生成的截图",
                            onClick = onRequestMedia,
                        )
                    }
                    if (!permissions.overlayGranted) {
                        ArrowPreference(
                            title = "悬浮窗权限",
                            summary = "截图后在屏幕边缘弹出 3 秒快捷胶囊",
                            onClick = onRequestOverlay,
                        )
                    }
                }
            }
        }

        item {
            SmallTitle(text = "同步记录（${state.history.size}）")
            if (state.history.isEmpty()) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    BasicComponent(
                        title = "暂无同步记录",
                        summary = "截屏后通过右侧胶囊快捷推送，或从任意应用分享文本/图片到 SnapBeam。",
                    )
                }
            } else {
                Card(modifier = Modifier.fillMaxWidth()) {
                    state.history.forEach { item ->
                        val timeText = remember(item.createdAt) {
                            if (item.createdAt > 0L) {
                                DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(item.createdAt))
                            } else {
                                "--:--"
                            }
                        }
                        val titleText = when {
                            item.kind == "text" && item.burned && item.textContent.isBlank() -> "内容已阅后焚毁"
                            item.kind == "text" -> item.textContent.lineSequence().firstOrNull()?.take(48) ?: "文本消息"
                            else -> item.filename.ifBlank { "加密图片" }
                        }
                        val summaryText = buildString {
                            append(if (item.outgoing) "发出" else "来自 ${item.senderName}")
                            append(" · ")
                            append(if (item.kind == "image") "图片" else "文本")
                            append(" · ")
                            append(timeText)
                            if (item.originApp.isNotBlank()) {
                                append(" · ")
                                append(item.originApp)
                            }
                        }
                        ArrowPreference(
                            title = titleText,
                            summary = summaryText,
                            endActions = {
                                if (item.burnAfterRead) {
                                    Text(
                                        text = if (item.burned) "已焚毁" else "阅后即焚",
                                        fontSize = 12.sp,
                                        color = MiuixTheme.colorScheme.error,
                                    )
                                }
                            },
                            onClick = { activeDetailItem = item },
                        )
                    }
                }
            }
        }
    }

    val detail = activeDetailItem
    WindowDialog(
        show = detail != null,
        title = if (detail?.kind == "image") detail.filename.ifBlank { "图片详情" } else "同步内容",
        summary = detail?.let {
            val dir = if (it.outgoing) "本机发出" else "来自 ${it.senderName}"
            "$dir · Epoch ${it.epoch}" + if (it.burnAfterRead) (if (it.burned) " · 已焚毁" else " · 阅后即焚") else ""
        },
        onDismissRequest = { activeDetailItem = null },
    ) {
        if (detail != null) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                if (detail.kind == "text") {
                    Text(
                        text = if (detail.burned && detail.textContent.isBlank()) {
                            "该消息已触发阅后即焚并销毁。"
                        } else {
                            detail.textContent
                        },
                        fontSize = 14.sp,
                    )
                } else if (detail.localImageUri.isNotBlank()) {
                    ImageUriPreview(uriStr = detail.localImageUri)
                } else {
                    Text(
                        text = "本地图片文件已焚毁或不可访问。",
                        fontSize = 13.sp,
                        color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Button(
                        onClick = {
                            onDeleteItem(detail)
                            activeDetailItem = null
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(
                            text = "删除",
                            maxLines = 1,
                            color = MiuixTheme.colorScheme.error,
                            style = MiuixTheme.textStyles.button,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                    if (detail.kind == "text" && detail.textContent.isNotBlank()) {
                        Button(
                            onClick = {
                                onCopyText(detail.textContent)
                                activeDetailItem = null
                            },
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColorsPrimary(),
                        ) {
                            Text(
                                text = "复制",
                                maxLines = 1,
                                style = MiuixTheme.textStyles.button,
                                fontWeight = FontWeight.Medium,
                            )
                        }
                    } else if (detail.kind == "image" && detail.localImageUri.isNotBlank()) {
                        Button(
                            onClick = {
                                onCopyImage(detail)
                                activeDetailItem = null
                            },
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColorsPrimary(),
                        ) {
                            Text(
                                text = "复制图片",
                                maxLines = 1,
                                style = MiuixTheme.textStyles.button,
                                fontWeight = FontWeight.Medium,
                            )
                        }
                    } else {
                        Button(
                            onClick = { activeDetailItem = null },
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColorsPrimary(),
                        ) {
                            Text(
                                text = "关闭",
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

@Composable
private fun ImageUriPreview(uriStr: String) {
    val context = LocalContext.current
    val bitmap = remember(uriStr) {
        runCatching {
            val uri = Uri.parse(uriStr)
            context.contentResolver.openInputStream(uri)?.use { stream ->
                BitmapFactory.decodeStream(stream)?.asImageBitmap()
            }
        }.getOrNull()
    }
    if (bitmap != null) {
        Image(
            bitmap = bitmap,
            contentDescription = "图片预览",
            contentScale = ContentScale.Fit,
            modifier = Modifier
                .fillMaxWidth()
                .height(240.dp)
                .clip(RoundedCornerShape(12.dp)),
        )
    } else {
        Text(
            text = "无法解码本地图片：$uriStr",
            fontSize = 12.sp,
            color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
        )
    }
}
