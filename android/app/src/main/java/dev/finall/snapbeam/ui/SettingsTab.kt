package dev.finall.snapbeam.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.finall.snapbeam.storage.CaptureMode
import dev.finall.snapbeam.storage.IdentityState
import top.yukonga.miuix.kmp.basic.BasicComponent
import top.yukonga.miuix.kmp.basic.BasicComponentDefaults
import top.yukonga.miuix.kmp.basic.Button
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.ScrollBehavior
import top.yukonga.miuix.kmp.basic.SmallTitle
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TextField
import top.yukonga.miuix.kmp.preference.ArrowPreference
import top.yukonga.miuix.kmp.preference.OverlayDropdownPreference
import top.yukonga.miuix.kmp.preference.SwitchPreference
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.window.WindowDialog

@Composable
fun SettingsTab(
    state: IdentityState,
    suAvailable: Boolean,
    batteryOptimizationIgnored: Boolean,
    healthStatus: String?,
    onRequestIgnoreBatteryOptimization: () -> Unit,
    onOpenAppSettings: () -> Unit,
    onSaveServerUrl: (String) -> Unit,
    onTestHealth: (String) -> Unit,
    onSelectCaptureMode: (CaptureMode) -> Unit,
    onSelectTtlHours: (Int) -> Unit,
    onToggleAutoSyncClipboard: (Boolean) -> Unit,
    onToggleRootEnhance: (Boolean) -> Unit,
    onAddBlacklistPkg: (String) -> Unit,
    onRemoveBlacklistPkg: (String) -> Unit,
    onResetBlacklist: () -> Unit,
    onResetVault: () -> Unit,
    scrollBehavior: ScrollBehavior,
    contentPadding: PaddingValues,
) {
    var showServerDialog by remember { mutableStateOf(false) }
    var showBlacklistDialog by remember { mutableStateOf(false) }
    var showResetConfirm by remember { mutableStateOf(false) }

    var urlInput by remember(state.serverUrl) { mutableStateOf(state.serverUrl) }
    var pkgInput by remember { mutableStateOf("") }

    val modes = CaptureMode.entries
    val selectedModeIndex = modes.indexOf(state.captureMode).coerceAtLeast(0)
    val ttlOptions = listOf(1, 6, 24, 72, 168)
    val ttlLabels = ttlOptions.map { if (it >= 24) "${it / 24} 天" else "$it 小时" }
    val selectedTtlIndex = ttlOptions.indexOf(state.ttlHours).coerceAtLeast(2)

    val modeDesc = when (state.captureMode) {
        CaptureMode.CAPSULE -> "截图后右侧弹出 3s 快捷胶囊（推 Mac / 焚毁推）"
        CaptureMode.AUTO -> "截图后自动后台加密同步并弹出 1.5s 状态提示"
        CaptureMode.MANUAL -> "仅通过手动按钮或系统分享菜单推送"
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .nestedScroll(scrollBehavior.nestedScrollConnection),
        contentPadding = contentPadding,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            SmallTitle(text = "服务端")
            Card(modifier = Modifier.fillMaxWidth()) {
                ArrowPreference(
                    title = "服务端地址",
                    summary = state.serverUrl,
                    onClick = {
                        urlInput = state.serverUrl
                        showServerDialog = true
                    },
                )
                ArrowPreference(
                    title = "测试连通性",
                    summary = healthStatus ?: "检测 ${state.serverUrl}/healthz 健康状态",
                    onClick = { onTestHealth(state.serverUrl) },
                )
            }
        }

        item {
            SmallTitle(text = "后台保活")
            Card(modifier = Modifier.fillMaxWidth()) {
                ArrowPreference(
                    title = "忽略电池优化",
                    summary = if (batteryOptimizationIgnored) {
                        "已设为不受电池优化限制，息屏后仍保持加密通道在线"
                    } else {
                        "未开启：系统可能在息屏或后台时冻结网络并回收服务，点击设为无限制"
                    },
                    onClick = onRequestIgnoreBatteryOptimization,
                )
                ArrowPreference(
                    title = "系统自启动与后台锁定",
                    summary = "在应用信息中开启自启动、省电策略设为无限制并锁定后台",
                    onClick = onOpenAppSettings,
                )
            }
        }

        item {
            SmallTitle(text = "同步行为")
            Card(modifier = Modifier.fillMaxWidth()) {
                OverlayDropdownPreference(
                    items = modes.map { it.label },
                    selectedIndex = selectedModeIndex,
                    title = "截图与同步模式",
                    summary = modeDesc,
                    showValue = true,
                    renderInRootScaffold = true,
                    onSelectedIndexChange = { idx -> onSelectCaptureMode(modes[idx]) },
                )
                OverlayDropdownPreference(
                    items = ttlLabels,
                    selectedIndex = selectedTtlIndex,
                    title = "默认密文有效期",
                    summary = "服务端过期后物理删除密文与 Blob",
                    showValue = true,
                    renderInRootScaffold = true,
                    onSelectedIndexChange = { idx -> onSelectTtlHours(ttlOptions[idx]) },
                )
                SwitchPreference(
                    checked = state.autoSyncClipboard,
                    onCheckedChange = onToggleAutoSyncClipboard,
                    title = "后台剪贴板自动同步",
                    summary = "通过 Root/Shell 权限实时监听复制的文本与图片并静默同步至 Mac（自动过滤密码管理与黑名单应用）",
                )
                SwitchPreference(
                    checked = state.rootEnhance,
                    onCheckedChange = onToggleRootEnhance,
                    title = "Root 静默清理增强",
                    summary = if (suAvailable) {
                        "已检测到 Root 授权，开启后“焚毁推”将静默删图并同步清理相册 MediaStore 索引"
                    } else if (state.rootEnhance) {
                        "暂未检测到 Root 授权（请在 SukiSU / Magisk 为 SnapBeam 放行），将弹出系统删除确认"
                    } else {
                        "未检测到 su（SukiSU 授权后可开启，否则通过系统删除确认弹窗清理本地截图与索引）"
                    },
                )
            }
        }

        item {
            SmallTitle(text = "隐私与安全")
            Card(modifier = Modifier.fillMaxWidth()) {
                ArrowPreference(
                    title = "敏感应用黑名单",
                    summary = "已拦截 ${state.blacklistPackages.size} 个应用（密码管理器、银行等）",
                    onClick = { showBlacklistDialog = true },
                )
                BasicComponent(
                    title = "Ed25519 公钥",
                    summary = state.signPubB64.take(28) + "…",
                )
                ArrowPreference(
                    title = "重置本机密钥并退出 Vault",
                    summary = "清除 Vault 绑定并重新生成设备身份密钥",
                    titleColor = BasicComponentDefaults.titleColor(color = MiuixTheme.colorScheme.error),
                    onClick = { showResetConfirm = true },
                )
            }
        }
    }

    WindowDialog(
        show = showServerDialog,
        title = "修改服务端地址",
        summary = "默认 http://127.0.0.1:8787（配合 adb reverse），也可填局域网或 HTTPS 域名。",
        onDismissRequest = { showServerDialog = false },
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            TextField(
                value = urlInput,
                onValueChange = { urlInput = it },
                label = "Server URL",
                useLabelAsPlaceholder = true,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            if (!healthStatus.isNullOrBlank()) {
                Text(
                    text = healthStatus,
                    fontSize = 12.sp,
                    color = MiuixTheme.colorScheme.primary,
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Button(
                    onClick = { onTestHealth(urlInput) },
                    modifier = Modifier.weight(1f),
                ) {
                    Text(
                        text = "测试连通",
                        maxLines = 1,
                        style = MiuixTheme.textStyles.button,
                        fontWeight = FontWeight.Medium,
                    )
                }
                Button(
                    onClick = {
                        onSaveServerUrl(urlInput)
                        showServerDialog = false
                    },
                    modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColorsPrimary(),
                ) {
                    Text(
                        text = "保存并重连",
                        maxLines = 1,
                        style = MiuixTheme.textStyles.button,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
        }
    }

    WindowDialog(
        show = showBlacklistDialog,
        title = "敏感应用包名黑名单",
        summary = "来自以下应用或系统标记为敏感的剪贴板/截图不会同步上云。",
        onDismissRequest = { showBlacklistDialog = false },
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                TextField(
                    value = pkgInput,
                    onValueChange = { pkgInput = it },
                    label = "输入包名（如 com.example.bank）",
                    useLabelAsPlaceholder = true,
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                Button(
                    onClick = {
                        val clean = pkgInput.trim()
                        if (clean.isNotEmpty()) {
                            onAddBlacklistPkg(clean)
                            pkgInput = ""
                        }
                    },
                    colors = ButtonDefaults.buttonColorsPrimary(),
                ) {
                    Text(
                        text = "添加",
                        maxLines = 1,
                        style = MiuixTheme.textStyles.button,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 260.dp)
                    .verticalScroll(rememberScrollState()),
            ) {
                state.blacklistPackages.forEach { pkg ->
                    BasicComponent(
                        title = pkg,
                        endActions = {
                            Text(
                                text = "移除",
                                fontSize = 13.sp,
                                color = MiuixTheme.colorScheme.error,
                            )
                        },
                        onClick = { onRemoveBlacklistPkg(pkg) },
                    )
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Button(
                    onClick = onResetBlacklist,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(
                        text = "恢复默认",
                        maxLines = 1,
                        style = MiuixTheme.textStyles.button,
                        fontWeight = FontWeight.Medium,
                    )
                }
                Button(
                    onClick = { showBlacklistDialog = false },
                    modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColorsPrimary(),
                ) {
                    Text(
                        text = "完成",
                        maxLines = 1,
                        style = MiuixTheme.textStyles.button,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
        }
    }

    WindowDialog(
        show = showResetConfirm,
        title = "重置本机身份",
        summary = "确定清除本地保存的 Vault 绑定、Epoch 密钥并重新生成 Ed25519/X25519 密钥对吗？",
        onDismissRequest = { showResetConfirm = false },
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(
                onClick = { showResetConfirm = false },
                modifier = Modifier.weight(1f),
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
                    showResetConfirm = false
                    onResetVault()
                },
                modifier = Modifier.weight(1f),
                colors = ButtonDefaults.buttonColorsPrimary(),
            ) {
                Text(
                    text = "确定重置",
                    maxLines = 1,
                    style = MiuixTheme.textStyles.button,
                    fontWeight = FontWeight.Medium,
                )
            }
        }
    }
}
