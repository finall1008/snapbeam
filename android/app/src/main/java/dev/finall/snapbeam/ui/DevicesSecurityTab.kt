package dev.finall.snapbeam.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.finall.snapbeam.crypto.SnapBeamCrypto
import dev.finall.snapbeam.net.PairingResponse
import dev.finall.snapbeam.storage.IdentityState
import dev.finall.snapbeam.storage.TrustedDeviceRecord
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
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.window.WindowDialog
import java.text.DateFormat
import java.util.Date

@Composable
fun DevicesSecurityTab(
    state: IdentityState,
    devices: List<TrustedDeviceRecord>,
    activePairing: PairingResponse?,
    busy: Boolean,
    onBootstrapVault: (serverUrl: String, bootstrapToken: String) -> Unit,
    onJoinVault: (serverUrl: String, pairCode: String) -> Unit,
    onCheckPendingApproval: () -> Unit,
    onCancelPending: () -> Unit,
    onGeneratePairCode: () -> Unit,
    onCopyText: (String) -> Unit,
    onApproveDevice: (TrustedDeviceRecord) -> Unit,
    onRevokeDevice: (TrustedDeviceRecord) -> Unit,
    scrollBehavior: ScrollBehavior,
    contentPadding: PaddingValues,
) {
    var showJoinDialog by remember { mutableStateOf(false) }
    var showBootstrapDialog by remember { mutableStateOf(false) }
    var showPairingDialog by remember { mutableStateOf(false) }
    var approveConfirmTarget by remember { mutableStateOf<TrustedDeviceRecord?>(null) }
    var revokeConfirmTarget by remember { mutableStateOf<TrustedDeviceRecord?>(null) }

    var serverInput by remember(state.serverUrl) { mutableStateOf(state.serverUrl) }
    var pairCodeInput by remember { mutableStateOf("") }
    var bootstrapTokenInput by remember { mutableStateOf("") }

    val pendingDevices = remember(devices) { devices.filter { it.status == "pending" } }
    val authorizedDevices = remember(devices) { devices.filter { it.status != "pending" } }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .nestedScroll(scrollBehavior.nestedScrollConnection),
        contentPadding = contentPadding,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (!state.isVaultJoined && !state.isPendingApproval) {
            item {
                SmallTitle(text = "接入加密空间")
                Card(modifier = Modifier.fillMaxWidth()) {
                    ArrowPreference(
                        title = "加入已有加密空间",
                        summary = "输入 Mac 或主设备生成的一次性配对码",
                        enabled = !busy,
                        onClick = {
                            serverInput = state.serverUrl
                            pairCodeInput = ""
                            showJoinDialog = true
                        },
                    )
                    ArrowPreference(
                        title = "初始化新加密空间",
                        summary = "将本机设为创世设备，生成 Epoch 1 空间密钥",
                        enabled = !busy,
                        onClick = {
                            serverInput = state.serverUrl
                            bootstrapTokenInput = ""
                            showBootstrapDialog = true
                        },
                    )
                }
            }

            item {
                SmallTitle(text = "本机身份")
                Card(modifier = Modifier.fillMaxWidth()) {
                    BasicComponent(
                        title = "设备名称",
                        endActions = {
                            Text(
                                text = state.deviceName,
                                fontSize = 14.sp,
                                color = MiuixTheme.colorScheme.onSurfaceVariantActions,
                            )
                        },
                    )
                    BasicComponent(
                        title = "设备 ID",
                        summary = state.deviceId,
                    )
                    BasicComponent(
                        title = "Ed25519 公钥",
                        summary = state.signPubB64.take(28) + "…",
                    )
                }
            }
        } else if (state.isPendingApproval) {
            item {
                SmallTitle(text = "配对等待中")
                Card(modifier = Modifier.fillMaxWidth()) {
                    BasicComponent(
                        title = "等待主设备批准加入",
                        summary = "请在主设备上核对 6 位安全核验码一致后再点批准",
                    )
                    BasicComponent(
                        title = "6 位安全核验码",
                        summary = "SAS Safety Number",
                        endActions = {
                            Text(
                                text = SnapBeamCrypto.formatSasGrouped(state.pendingSasCode),
                                fontSize = 20.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace,
                                color = MiuixTheme.colorScheme.primary,
                            )
                        },
                    )
                    ArrowPreference(
                        title = if (busy) "查询中…" else "检查审批状态",
                        summary = "手动拉取最新设备状态与加密密钥",
                        enabled = !busy,
                        onClick = onCheckPendingApproval,
                    )
                    ArrowPreference(
                        title = "取消等待",
                        summary = "放弃当前申请并返回重连",
                        titleColor = BasicComponentDefaults.titleColor(color = MiuixTheme.colorScheme.error),
                        onClick = onCancelPending,
                    )
                }
            }
        } else {
            item {
                SmallTitle(text = "空间概览")
                Card(modifier = Modifier.fillMaxWidth()) {
                    BasicComponent(
                        title = "加密空间（Vault）",
                        summary = state.vaultId,
                        endActions = {
                            Text(
                                text = "Epoch ${state.currentEpoch}",
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Medium,
                                color = MiuixTheme.colorScheme.primary,
                            )
                        },
                    )
                    ArrowPreference(
                        title = "邀请新设备",
                        summary = if (activePairing != null) {
                            "当前配对码：${activePairing.pairCode}（点击查看或复制）"
                        } else {
                            "生成 5 分钟有效的一次性配对码"
                        },
                        enabled = !busy,
                        onClick = {
                            if (activePairing == null) {
                                onGeneratePairCode()
                            }
                            showPairingDialog = true
                        },
                    )
                }
            }

            if (pendingDevices.isNotEmpty()) {
                item {
                    SmallTitle(text = "待审批设备（${pendingDevices.size}）")
                    Card(modifier = Modifier.fillMaxWidth()) {
                        pendingDevices.forEach { dev ->
                            val sas = remember(dev, state.vaultId) {
                                dev.sasCode.ifBlank {
                                    SnapBeamCrypto.computeSasCode(
                                        state.vaultId,
                                        dev.deviceId,
                                        dev.signPubB64,
                                        dev.kxPubB64,
                                    )
                                }
                            }
                            ArrowPreference(
                                title = "${dev.name}（${dev.platform}）",
                                summary = "核验码 ${SnapBeamCrypto.formatSasGrouped(sas)} · 点击核对并批准",
                                endActions = {
                                    Text(
                                        text = "待批准",
                                        fontSize = 13.sp,
                                        color = MiuixTheme.colorScheme.primary,
                                    )
                                },
                                enabled = !busy,
                                onClick = { approveConfirmTarget = dev },
                            )
                        }
                    }
                }
            }

            item {
                SmallTitle(text = "空间设备（${authorizedDevices.size}）")
                Card(modifier = Modifier.fillMaxWidth()) {
                    authorizedDevices.forEach { dev ->
                        val isSelf = dev.deviceId == state.deviceId
                        val statusText = when {
                            isSelf -> "本机"
                            dev.status == "revoked" -> "已吊销"
                            else -> "活跃"
                        }
                        if (!isSelf && dev.status == "active") {
                            ArrowPreference(
                                title = dev.name,
                                summary = "${dev.platform} · ${dev.deviceId.take(12)}…",
                                endActions = {
                                    Text(
                                        text = statusText,
                                        fontSize = 13.sp,
                                        color = MiuixTheme.colorScheme.primary,
                                    )
                                },
                                enabled = !busy,
                                onClick = { revokeConfirmTarget = dev },
                            )
                        } else {
                            BasicComponent(
                                title = dev.name + if (isSelf) "（本机）" else "",
                                summary = "${dev.platform} · ${dev.deviceId.take(12)}…",
                                endActions = {
                                    Text(
                                        text = statusText,
                                        fontSize = 13.sp,
                                        color = if (dev.status == "revoked") {
                                            MiuixTheme.colorScheme.error
                                        } else {
                                            MiuixTheme.colorScheme.onSurfaceVariantActions
                                        },
                                    )
                                },
                            )
                        }
                    }
                }
            }
        }
    }

    WindowDialog(
        show = showJoinDialog,
        title = "加入已有加密空间",
        summary = "填写自建服务端地址，并输入已有设备生成的 8 位配对码。",
        onDismissRequest = { showJoinDialog = false },
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            TextField(
                value = serverInput,
                onValueChange = { serverInput = it },
                label = "服务端地址（如 http://127.0.0.1:8787）",
                useLabelAsPlaceholder = true,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            TextField(
                value = pairCodeInput,
                onValueChange = { pairCodeInput = it.uppercase() },
                label = "一次性配对码（如 ABCD1234）",
                useLabelAsPlaceholder = true,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Button(
                    onClick = { showJoinDialog = false },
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
                        showJoinDialog = false
                        onJoinVault(serverInput, pairCodeInput)
                    },
                    modifier = Modifier.weight(1f),
                    enabled = !busy && serverInput.isNotBlank() && pairCodeInput.isNotBlank(),
                    colors = ButtonDefaults.buttonColorsPrimary(),
                ) {
                    Text(
                        text = "申请加入",
                        maxLines = 1,
                        style = MiuixTheme.textStyles.button,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
        }
    }

    WindowDialog(
        show = showBootstrapDialog,
        title = "初始化新加密空间",
        summary = "本机生成独立密钥对及 Epoch 1 空间密钥。",
        onDismissRequest = { showBootstrapDialog = false },
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            TextField(
                value = serverInput,
                onValueChange = { serverInput = it },
                label = "服务端地址（如 http://127.0.0.1:8787）",
                useLabelAsPlaceholder = true,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            TextField(
                value = bootstrapTokenInput,
                onValueChange = { bootstrapTokenInput = it },
                label = "Bootstrap Token（可选，未配置留空）",
                useLabelAsPlaceholder = true,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Button(
                    onClick = { showBootstrapDialog = false },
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
                        showBootstrapDialog = false
                        onBootstrapVault(serverInput, bootstrapTokenInput)
                    },
                    modifier = Modifier.weight(1f),
                    enabled = !busy && serverInput.isNotBlank(),
                    colors = ButtonDefaults.buttonColorsPrimary(),
                ) {
                    Text(
                        text = "创建空间",
                        maxLines = 1,
                        style = MiuixTheme.textStyles.button,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
        }
    }

    WindowDialog(
        show = showPairingDialog,
        title = "设备配对码",
        summary = activePairing?.let {
            val exp = DateFormat.getTimeInstance(DateFormat.MEDIUM).format(Date(it.expiresAt))
            "有效期至 $exp，在新设备上输入此配对码即可发起加入申请。"
        } ?: "正在向服务端申请一次性配对码…",
        onDismissRequest = { showPairingDialog = false },
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            if (activePairing != null) {
                Text(
                    text = activePairing.pairCode,
                    fontSize = 28.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                    color = MiuixTheme.colorScheme.primary,
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Button(
                    onClick = onGeneratePairCode,
                    modifier = Modifier.weight(1f),
                    enabled = !busy,
                ) {
                    Text(
                        text = "重新生成",
                        maxLines = 1,
                        style = MiuixTheme.textStyles.button,
                        fontWeight = FontWeight.Medium,
                    )
                }
                Button(
                    onClick = {
                        activePairing?.pairCode?.let(onCopyText)
                        showPairingDialog = false
                    },
                    modifier = Modifier.weight(1f),
                    enabled = activePairing != null,
                    colors = ButtonDefaults.buttonColorsPrimary(),
                ) {
                    Text(
                        text = "复制并关闭",
                        maxLines = 1,
                        style = MiuixTheme.textStyles.button,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
        }
    }

    val approveTarget = approveConfirmTarget
    WindowDialog(
        show = approveTarget != null,
        title = "审批新设备",
        summary = approveTarget?.let {
            "请确认「${it.name}（${it.platform}）」屏幕上的 6 位 SAS 安全核验码完全一致后再批准。"
        },
        onDismissRequest = { approveConfirmTarget = null },
    ) {
        if (approveTarget != null) {
            val sas = remember(approveTarget, state.vaultId) {
                approveTarget.sasCode.ifBlank {
                    SnapBeamCrypto.computeSasCode(
                        state.vaultId,
                        approveTarget.deviceId,
                        approveTarget.signPubB64,
                        approveTarget.kxPubB64,
                    )
                }
            }
            Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                Text(
                    text = SnapBeamCrypto.formatSasGrouped(sas),
                    fontSize = 28.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                    color = MiuixTheme.colorScheme.primary,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Button(
                        onClick = { approveConfirmTarget = null },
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
                            val target = approveTarget
                            approveConfirmTarget = null
                            onApproveDevice(target)
                        },
                        modifier = Modifier.weight(1f),
                        enabled = !busy,
                        colors = ButtonDefaults.buttonColorsPrimary(),
                    ) {
                        Text(
                            text = "批准加入",
                            maxLines = 1,
                            style = MiuixTheme.textStyles.button,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                }
            }
        }
    }

    val revokeTarget = revokeConfirmTarget
    WindowDialog(
        show = revokeTarget != null,
        title = "吊销设备确认",
        summary = revokeTarget?.let {
            "将吊销「${it.name}」的访问权限，并在本地生成 Epoch ${state.currentEpoch + 1} 新密钥重新分发给其余活跃设备。"
        },
        onDismissRequest = { revokeConfirmTarget = null },
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(
                onClick = { revokeConfirmTarget = null },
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
                    val target = revokeTarget
                    revokeConfirmTarget = null
                    if (target != null) onRevokeDevice(target)
                },
                modifier = Modifier.weight(1f),
                colors = ButtonDefaults.buttonColorsPrimary(),
            ) {
                Text(
                    text = "确认吊销",
                    maxLines = 1,
                    style = MiuixTheme.textStyles.button,
                    fontWeight = FontWeight.Medium,
                )
            }
        }
    }
}
