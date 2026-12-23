package dev.finall.snapbeam.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.graphics.Color as AndroidColor
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.OpenableColumns
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat
import androidx.lifecycle.lifecycleScope
import dev.finall.snapbeam.SnapBeamApp
import dev.finall.snapbeam.capture.PrivacyFilter
import dev.finall.snapbeam.capture.RootHelper
import dev.finall.snapbeam.capture.ScreenshotObserver
import dev.finall.snapbeam.crypto.SnapBeamCrypto
import dev.finall.snapbeam.net.PairingResponse
import dev.finall.snapbeam.storage.ClipboardImageCache
import dev.finall.snapbeam.storage.IdentityState
import dev.finall.snapbeam.storage.SyncHistoryItem
import dev.finall.snapbeam.sync.SyncForegroundService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import top.yukonga.miuix.kmp.basic.Button
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.FloatingNavigationBar
import top.yukonga.miuix.kmp.basic.FloatingNavigationBarItem
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.CloudFill
import top.yukonga.miuix.kmp.icon.extended.Lock
import top.yukonga.miuix.kmp.icon.extended.Refresh
import top.yukonga.miuix.kmp.icon.extended.Settings as SettingsIcon
import top.yukonga.miuix.kmp.theme.ColorSchemeMode
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.ThemeController
import top.yukonga.miuix.kmp.window.WindowDialog
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

class MainActivity : ComponentActivity() {

    private lateinit var app: SnapBeamApp
    private val permissionState = mutableStateOf(
        PermissionStatus(
            mediaGranted = false,
            overlayGranted = false,
        ),
    )
    private val batteryOptimizationIgnored = mutableStateOf(false)
    private val dialogNotice = mutableStateOf<String?>(null)
    private val burnAfterReadFlag = mutableStateOf(false)
    private val selectedTabState = mutableIntStateOf(0)

    private val requestMediaLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) {
        refreshPermissionState()
        app.screenshotObserver.start()
        SyncForegroundService.start(this, SyncForegroundService.ACTION_REFRESH_OBSERVERS)
        showToast(
            if (ScreenshotObserver.hasMediaPermission(this)) "已开启相册读取，截图监听已激活"
            else "未授予相册读取权限，暂无法自动识别截图",
        )
    }

    private val pickImageLauncher = registerForActivityResult(
        ActivityResultContracts.PickVisualMedia(),
    ) { uri ->
        if (uri != null) {
            sendImageUri(uri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        app = SnapBeamApp.from(this)
        handleInitialTab(intent)
        refreshPermissionState()
        SyncForegroundService.start(this)

        setContent {
            val dark = isSystemInDarkTheme()
            val theme = remember(dark) {
                ThemeController(colorSchemeMode = if (dark) ColorSchemeMode.Dark else ColorSchemeMode.Light)
            }
            val view = LocalView.current
            DisposableEffect(view, dark) {
                WindowCompat.setDecorFitsSystemWindows(window, false)
                @Suppress("DEPRECATION")
                window.statusBarColor = AndroidColor.TRANSPARENT
                @Suppress("DEPRECATION")
                window.navigationBarColor = AndroidColor.TRANSPARENT
                if (Build.VERSION.SDK_INT >= 29) {
                    window.isNavigationBarContrastEnforced = false
                }
                val controller = WindowCompat.getInsetsController(window, view)
                controller.isAppearanceLightStatusBars = !dark
                controller.isAppearanceLightNavigationBars = !dark
                onDispose {}
            }

            val state by app.identityStore.stateFlow.collectAsState()
            val connState by app.syncEngine.connectionState.collectAsState()
            val lastError by app.syncEngine.lastError.collectAsState()
            val devices by app.syncEngine.activeDevices.collectAsState()

            val perms by permissionState
            val batteryIgnored by batteryOptimizationIgnored
            var modalNotice by dialogNotice
            var burnAfterRead by burnAfterReadFlag
            var selectedTab by selectedTabState

            var devicesBusy by remember { mutableStateOf(false) }
            var activePairing by remember { mutableStateOf<PairingResponse?>(null) }
            var suAvailable by remember { mutableStateOf(false) }
            var healthStatus by remember { mutableStateOf<String?>(null) }

            val scope = rememberCoroutineScope()

            LaunchedEffect(state.rootEnhance) {
                suAvailable = withContext(Dispatchers.IO) {
                    RootHelper.isSuAvailable(checkActiveGrant = state.rootEnhance)
                }
            }

            MiuixTheme(controller = theme) {
                val scrollBehavior = key(selectedTab) { MiuixScrollBehavior() }
                val pageTitle = when (selectedTab) {
                    0 -> "SnapBeam"
                    1 -> "设备"
                    else -> "设置"
                }

                Scaffold(
                    topBar = {
                        TopAppBar(
                            title = pageTitle,
                            actions = {
                                if (selectedTab == 1 && state.isVaultJoined) {
                                    IconButton(
                                        onClick = {
                                            scope.launch {
                                                devicesBusy = true
                                                runCatching { app.syncEngine.refreshDevices() }
                                                    .onSuccess { showToast("设备列表已刷新") }
                                                    .onFailure { modalNotice = "刷新失败：${it.message}" }
                                                devicesBusy = false
                                            }
                                        },
                                        enabled = !devicesBusy,
                                    ) {
                                        Icon(MiuixIcons.Refresh, contentDescription = "刷新设备")
                                    }
                                }
                            },
                            scrollBehavior = scrollBehavior,
                        )
                    },
                    bottomBar = {
                        FloatingNavigationBar {
                            FloatingNavigationBarItem(
                                selected = selectedTab == 0,
                                onClick = { selectedTab = 0 },
                                icon = MiuixIcons.CloudFill,
                                label = "同步",
                            )
                            FloatingNavigationBarItem(
                                selected = selectedTab == 1,
                                onClick = {
                                    selectedTab = 1
                                    if (state.isVaultJoined) {
                                        scope.launch {
                                            runCatching { app.syncEngine.refreshDevices() }
                                        }
                                    }
                                },
                                icon = MiuixIcons.Lock,
                                label = "设备",
                            )
                            FloatingNavigationBarItem(
                                selected = selectedTab == 2,
                                onClick = { selectedTab = 2 },
                                icon = MiuixIcons.SettingsIcon,
                                label = "设置",
                            )
                        }
                    },
                ) { padding ->
                    val layoutDirection = LocalLayoutDirection.current
                    val listPadding = PaddingValues(
                        start = 12.dp,
                        top = 12.dp,
                        end = 12.dp,
                        bottom = padding.calculateBottomPadding() + 16.dp,
                    )
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(
                                start = padding.calculateStartPadding(layoutDirection),
                                top = padding.calculateTopPadding(),
                                end = padding.calculateEndPadding(layoutDirection),
                            ),
                    ) {
                        when (selectedTab) {
                            0 -> SyncStreamTab(
                                state = state,
                                connectionState = connState,
                                lastError = lastError,
                                permissions = perms,
                                burnAfterRead = burnAfterRead,
                                onBurnAfterReadChange = { burnAfterRead = it },
                                onReconnect = {
                                    SyncForegroundService.start(
                                        this@MainActivity,
                                        SyncForegroundService.ACTION_REFRESH_OBSERVERS,
                                    )
                                    showToast("正在重连加密通道…")
                                },
                                onRequestMedia = {
                                    requestMediaLauncher.launch(
                                        arrayOf(
                                            Manifest.permission.READ_MEDIA_IMAGES,
                                            Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED,
                                        ),
                                    )
                                },
                                onRequestOverlay = {
                                    startActivity(
                                        Intent(
                                            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                                            Uri.parse("package:$packageName"),
                                        ),
                                    )
                                },
                                onPushClipboard = { pushClipboardFromUi(burnAfterRead) },
                                onPickImage = {
                                    pickImageLauncher.launch(
                                        PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly),
                                    )
                                },
                                onCopyText = { text -> copyTextWithAntiLoop(text) },
                                onCopyImage = { item -> copyImageToClipboardWithAntiLoop(item) },
                                onDeleteItem = { item ->
                                    scope.launch {
                                        app.syncEngine.deleteItemRemote(item.itemId)
                                        showToast("已删除记录")
                                    }
                                },
                                onGoToPairing = { selectedTab = 1 },
                                scrollBehavior = scrollBehavior,
                                contentPadding = listPadding,
                            )

                            1 -> DevicesSecurityTab(
                                state = state,
                                devices = devices,
                                activePairing = activePairing,
                                busy = devicesBusy,
                                onBootstrapVault = { url, token ->
                                    scope.launch {
                                        devicesBusy = true
                                        runCatching {
                                            app.identityStore.update { it.copy(serverUrl = url.trim().trimEnd('/')) }
                                            app.syncEngine.bootstrapNewVault(token.takeIf { it.isNotBlank() })
                                        }.onSuccess {
                                            showToast("已创建全新 Vault（Epoch 1）")
                                            SyncForegroundService.start(
                                                this@MainActivity,
                                                SyncForegroundService.ACTION_REFRESH_OBSERVERS,
                                            )
                                        }.onFailure { err ->
                                            modalNotice = "创建空间失败：${err.message}"
                                        }
                                        devicesBusy = false
                                    }
                                },
                                onJoinVault = { url, code ->
                                    scope.launch {
                                        devicesBusy = true
                                        runCatching {
                                            app.syncEngine.joinVaultWithPairCode(url, code)
                                        }.onSuccess { resp ->
                                            showToast("已提交申请，请核对 SAS：${SnapBeamCrypto.formatSasGrouped(resp.sasCode)}")
                                        }.onFailure { err ->
                                            modalNotice = "加入空间失败：${err.message}"
                                        }
                                        devicesBusy = false
                                    }
                                },
                                onCheckPendingApproval = {
                                    scope.launch {
                                        devicesBusy = true
                                        runCatching {
                                            app.syncEngine.checkPendingApprovalOnce()
                                        }.onSuccess { approved ->
                                            showToast(if (approved) "已获批准，密钥同步完成" else "仍在等待主设备批准")
                                        }.onFailure { err ->
                                            modalNotice = "查询审批状态失败：${err.message}"
                                        }
                                        devicesBusy = false
                                    }
                                },
                                onCancelPending = {
                                    app.identityStore.resetVaultKeepIdentity()
                                    showToast("已取消加入等待")
                                },
                                onGeneratePairCode = {
                                    scope.launch {
                                        devicesBusy = true
                                        runCatching {
                                            app.syncEngine.createPairingCode()
                                        }.onSuccess { resp ->
                                            activePairing = resp
                                            showToast("配对码已生成：${resp.pairCode}")
                                        }.onFailure { err ->
                                            modalNotice = "生成配对码失败：${err.message}"
                                        }
                                        devicesBusy = false
                                    }
                                },
                                onCopyText = { txt -> copyTextWithAntiLoop(txt) },
                                onApproveDevice = { target ->
                                    scope.launch {
                                        devicesBusy = true
                                        runCatching {
                                            app.syncEngine.approveDevice(target)
                                        }.onSuccess {
                                            showToast("已批准 ${target.name} 并加密下发密钥")
                                        }.onFailure { err ->
                                            modalNotice = "批准失败：${err.message}"
                                        }
                                        devicesBusy = false
                                    }
                                },
                                onRevokeDevice = { target ->
                                    scope.launch {
                                        devicesBusy = true
                                        runCatching {
                                            app.syncEngine.revokeDevice(target.deviceId)
                                        }.onSuccess { resp ->
                                            showToast("已吊销 ${target.name}，密钥轮换至 Epoch ${resp.currentEpoch}")
                                        }.onFailure { err ->
                                            modalNotice = "吊销失败：${err.message}"
                                        }
                                        devicesBusy = false
                                    }
                                },
                                scrollBehavior = scrollBehavior,
                                contentPadding = listPadding,
                            )

                            2 -> SettingsTab(
                                state = state,
                                suAvailable = suAvailable,
                                batteryOptimizationIgnored = batteryIgnored,
                                healthStatus = healthStatus,
                                onRequestIgnoreBatteryOptimization = {
                                    requestIgnoreBatteryOptimization()
                                },
                                onOpenAppSettings = { openAppSettings() },
                                onSaveServerUrl = { url ->
                                    val clean = url.trim().trimEnd('/')
                                    if (clean.isNotEmpty()) {
                                        app.identityStore.update { it.copy(serverUrl = clean) }
                                        SyncForegroundService.start(
                                            this@MainActivity,
                                            SyncForegroundService.ACTION_REFRESH_OBSERVERS,
                                        )
                                        healthStatus = "已保存并重连：$clean"
                                        showToast("已保存服务端地址")
                                    }
                                },
                                onTestHealth = { url ->
                                    scope.launch {
                                        val clean = url.trim().trimEnd('/')
                                        healthStatus = "正在检测 $clean/healthz …"
                                        runCatching {
                                            app.syncEngine.testHealth(clean)
                                        }.onSuccess { hz ->
                                            healthStatus = "连通正常：status=${hz.status}, version=${hz.version}"
                                            showToast("服务端连通正常")
                                        }.onFailure { err ->
                                            healthStatus = "连通失败：${err.message}"
                                        }
                                    }
                                },
                                onSelectCaptureMode = { mode ->
                                    app.identityStore.update { it.copy(captureMode = mode) }
                                },
                                onSelectTtlHours = { hours ->
                                    app.identityStore.update { it.copy(ttlHours = hours) }
                                },
                                onToggleAutoSyncClipboard = { enabled ->
                                    app.identityStore.update { it.copy(autoSyncClipboard = enabled) }
                                    SyncForegroundService.start(
                                        this@MainActivity,
                                        SyncForegroundService.ACTION_REFRESH_OBSERVERS,
                                    )
                                },
                                onToggleRootEnhance = { enabled ->
                                    app.identityStore.update { it.copy(rootEnhance = enabled) }
                                    if (enabled) {
                                        scope.launch {
                                            val granted = withContext(Dispatchers.IO) { RootHelper.hasRootAccess() }
                                            suAvailable = granted
                                            if (granted) {
                                                SyncForegroundService.start(
                                                    this@MainActivity,
                                                    SyncForegroundService.ACTION_REFRESH_OBSERVERS,
                                                )
                                            }
                                            showToast(
                                                if (granted) "已获得 Root 授权，焚毁推将静默删图并清理相册索引"
                                                else "未检测到 Root 授权，请在 SukiSU / Magisk 为 SnapBeam 放行",
                                            )
                                        }
                                    } else {
                                        scope.launch {
                                            suAvailable = withContext(Dispatchers.IO) {
                                                RootHelper.isSuAvailable(checkActiveGrant = false)
                                            }
                                        }
                                    }
                                },
                                onAddBlacklistPkg = { pkg ->
                                    app.identityStore.update { cur ->
                                        if (cur.blacklistPackages.contains(pkg)) cur
                                        else cur.copy(blacklistPackages = cur.blacklistPackages + pkg)
                                    }
                                },
                                onRemoveBlacklistPkg = { pkg ->
                                    app.identityStore.update { cur ->
                                        cur.copy(blacklistPackages = cur.blacklistPackages.filterNot { it == pkg })
                                    }
                                },
                                onResetBlacklist = {
                                    app.identityStore.update {
                                        it.copy(blacklistPackages = IdentityState.DEFAULT_BLACKLIST_PACKAGES)
                                    }
                                    showToast("已恢复默认黑名单")
                                },
                                onResetVault = {
                                    app.syncEngine.stopRealtimeSync()
                                    app.identityStore.regenerateKeysAndResetVault()
                                    activePairing = null
                                    showToast("已重置本机密钥并退出 Vault")
                                },
                                scrollBehavior = scrollBehavior,
                                contentPadding = listPadding,
                            )
                        }
                    }
                }

                WindowDialog(
                    show = modalNotice != null,
                    title = "操作提示",
                    summary = modalNotice,
                    onDismissRequest = { modalNotice = null },
                ) {
                    Button(
                        onClick = { modalNotice = null },
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColorsPrimary(),
                    ) {
                        Text(
                            text = "确定",
                            maxLines = 1,
                            style = MiuixTheme.textStyles.button,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleInitialTab(intent)
    }

    override fun onResume() {
        super.onResume()
        refreshPermissionState()
        app.screenshotObserver.start()
    }

    private fun handleInitialTab(intent: Intent?) {
        val tab = intent?.getIntExtra(EXTRA_INITIAL_TAB, -1) ?: -1
        if (tab in 0..2) {
            selectedTabState.intValue = tab
        }
    }

    private fun refreshPermissionState() {
        val media = ScreenshotObserver.hasMediaPermission(this)
        val overlay = Settings.canDrawOverlays(this)
        permissionState.value = PermissionStatus(
            mediaGranted = media,
            overlayGranted = overlay,
        )
        val powerManager = getSystemService(PowerManager::class.java)
        batteryOptimizationIgnored.value =
            powerManager?.isIgnoringBatteryOptimizations(packageName) == true
    }

    private fun requestIgnoreBatteryOptimization() {
        val packageUri = Uri.parse("package:$packageName")
        val powerManager = getSystemService(PowerManager::class.java)
        val intent = if (powerManager?.isIgnoringBatteryOptimizations(packageName) == true) {
            Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        } else {
            Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, packageUri)
        }
        runCatching { startActivity(intent) }.onFailure {
            openAppSettings()
        }
    }

    private fun openAppSettings() {
        runCatching {
            startActivity(
                Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:$packageName"),
                ),
            )
        }
    }

    private fun pushClipboardFromUi(burnAfterRead: Boolean) {
        val cm = getSystemService(ClipboardManager::class.java)
        val clip = runCatching { cm.primaryClip }.getOrNull()
        if (clip == null || clip.itemCount <= 0) {
            showToast("当前剪贴板为空")
            return
        }
        if (PrivacyFilter.isClipboardSensitive(clip)) {
            dialogNotice.value = "检测到系统标记为敏感内容（EXTRA_IS_SENSITIVE），已自动拦截。"
            return
        }

        val uri = clip.getItemAt(0).uri
        if (uri != null) {
            val desc = clip.description
            val clipMime = (0 until desc.mimeTypeCount)
                .map { desc.getMimeType(it) }
                .firstOrNull { it.startsWith("image/", ignoreCase = true) }
                ?: runCatching { contentResolver.getType(uri) }.getOrNull()
                    ?.takeIf { it.startsWith("image/", ignoreCase = true) }

            if (clipMime != null) {
                lifecycleScope.launch {
                    showToast("正在加密推送剪贴板图片…")
                    runCatching {
                        withContext(Dispatchers.IO) {
                            val bytes = readUriBytesBounded(uri) ?: error("无法读取剪贴板图片或超过 20MB 限制")
                            val hash = SnapBeamCrypto.sha256Hex(bytes)
                            app.suppressClipboardHash(hash)
                            val ext = ClipboardImageCache.extensionForMimeOrBytes(clipMime, bytes)
                            app.syncEngine.sendImage(
                                imageBytes = bytes,
                                mime = clipMime,
                                filename = queryDisplayName(uri) ?: "clipboard.$ext",
                                originApp = packageName,
                                route = "clipboard",
                                burnAfterRead = burnAfterRead,
                                localImageUri = uri.toString(),
                            )
                        }
                    }.onSuccess {
                        showToast(if (burnAfterRead) "已加密推送剪贴板图片（阅后即焚）" else "已加密推送剪贴板图片")
                    }.onFailure { err ->
                        dialogNotice.value = "推送图片失败：${err.message}"
                    }
                }
                return
            }
        }

        val text = PrivacyFilter.extractPlainText(clip)
        if (text.isNullOrBlank()) {
            showToast("剪贴板中没有可推送的文本或图片")
            return
        }
        val hash = SnapBeamCrypto.sha256Hex(text.toByteArray(StandardCharsets.UTF_8))
        app.suppressClipboardHash(hash)
        lifecycleScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    app.syncEngine.sendText(
                        text = text,
                        originApp = packageName,
                        route = "clipboard",
                        burnAfterRead = burnAfterRead,
                    )
                }
            }.onSuccess {
                showToast(if (burnAfterRead) "已加密推送（阅后即焚）" else "已加密推送剪贴板")
            }.onFailure { err ->
                dialogNotice.value = "推送失败：${err.message}"
            }
        }
    }

    private fun readUriBytesBounded(uri: Uri, maxBytes: Int = 20 * 1024 * 1024): ByteArray? {
        return contentResolver.openInputStream(uri)?.use { input ->
            val baos = ByteArrayOutputStream()
            val buf = ByteArray(16 * 1024)
            var total = 0
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                total += n
                if (total > maxBytes) return null
                baos.write(buf, 0, n)
            }
            baos.toByteArray().takeIf { it.isNotEmpty() }
        }
    }

    private fun sendImageUri(uri: Uri) {
        val burn = burnAfterReadFlag.value
        lifecycleScope.launch {
            showToast("正在加密上传图片…")
            runCatching {
                withContext(Dispatchers.IO) {
                    val bytes = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                        ?: error("无法读取图片内容")
                    val mime = contentResolver.getType(uri) ?: "image/png"
                    val filename = queryDisplayName(uri) ?: "photo_${System.currentTimeMillis()}.png"
                    app.syncEngine.sendImage(
                        imageBytes = bytes,
                        mime = mime,
                        filename = filename,
                        originApp = packageName,
                        route = "inbox",
                        burnAfterRead = burn,
                        localImageUri = uri.toString(),
                    )
                }
            }.onSuccess {
                showToast(if (burn) "图片已加密推送（阅后即焚）" else "图片已加密推送")
            }.onFailure { err ->
                dialogNotice.value = "图片推送失败：${err.message}"
            }
        }
    }

    private fun copyTextWithAntiLoop(text: String) {
        val hash = SnapBeamCrypto.sha256Hex(text.toByteArray(StandardCharsets.UTF_8))
        app.suppressClipboardHash(hash)
        val cm = getSystemService(ClipboardManager::class.java)
        runCatching {
            cm.setPrimaryClip(ClipData.newPlainText("SnapBeam", text))
        }
        showToast("已复制到剪贴板")
    }

    private fun copyImageToClipboardWithAntiLoop(item: SyncHistoryItem) {
        if (item.localImageUri.isBlank()) return
        if (item.contentSha256.isNotBlank()) {
            app.suppressClipboardHash(item.contentSha256)
        }
        val cm = getSystemService(ClipboardManager::class.java)
        val ok = runCatching {
            val uri = Uri.parse(item.localImageUri)
            cm.setPrimaryClip(ClipData.newUri(contentResolver, "SnapBeam", uri))
            true
        }.getOrDefault(false)
        showToast(if (ok) "已复制图片到剪贴板" else "复制图片失败，缓存可能已清理")
    }

    private fun showToast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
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

    companion object {
        const val EXTRA_INITIAL_TAB = "initial_tab"
    }
}
