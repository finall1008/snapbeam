import AppKit
import SnapBeamCore
import SwiftUI

struct SettingsView: View {
    @ObservedObject var syncEngine: SyncEngine
    @Environment(\.dismiss) private var dismiss

    @State private var serverURLInput: String = ""
    @State private var ttlHoursInput: Int = 24
    @State private var healthResult: String?
    @State private var isCheckingHealth: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("SnapBeam 设置")
                    .font(.headline)
                Spacer()
                Button("完成") {
                    saveSettings()
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
            }

            Divider()

            Form {
                Section("服务器连接") {
                    TextField("服务器地址 (如 http://127.0.0.1:8080)", text: $serverURLInput)
                        .textFieldStyle(.roundedBorder)

                    HStack {
                        Button {
                            testHealth()
                        } label: {
                            if isCheckingHealth {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Text("测试连接")
                            }
                        }
                        .disabled(isCheckingHealth)

                        if let healthResult {
                            Text(healthResult)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                Section("同步与保留策略") {
                    Toggle("自动同步本机剪贴板", isOn: $syncEngine.autoSyncClipboard)

                    Stepper("默认消息有效期: \(ttlHoursInput) 小时", value: $ttlHoursInput, in: 1 ... 720)
                }

                Section("本地设备信息") {
                    LabeledContent("设备名称", value: syncEngine.identity.name)
                    LabeledContent("设备 ID", value: syncEngine.identity.deviceId)
                    LabeledContent("空间 ID", value: syncEngine.vaultId ?? "未初始化")
                    LabeledContent("密钥代数", value: "Epoch \(syncEngine.currentEpoch)")
                    LabeledContent("设备状态", value: syncEngine.deviceStatus?.rawValue ?? "未加入")

                    HStack {
                        Text("收件箱目录")
                        Spacer()
                        Button("在 Finder 中打开") {
                            if let url = try? syncEngine.keyStore.ensureInboxDirectory() {
                                NSWorkspace.shared.activateFileViewerSelecting([url])
                            }
                        }
                    }
                }
            }
            .formStyle(.grouped)
        }
        .padding(16)
        .frame(width: 440, height: 460)
        .onAppear {
            serverURLInput = syncEngine.serverURL
            ttlHoursInput = syncEngine.defaultTTLHours
        }
    }

    private func saveSettings() {
        let trimmed = serverURLInput.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty && trimmed != syncEngine.serverURL {
            syncEngine.serverURL = trimmed
            if syncEngine.deviceStatus == .active {
                syncEngine.stop()
                syncEngine.start()
            }
        }
        syncEngine.defaultTTLHours = ttlHoursInput
    }

    private func testHealth() {
        let candidate = serverURLInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !candidate.isEmpty else { return }
        isCheckingHealth = true
        healthResult = nil
        Task {
            defer { isCheckingHealth = false }
            do {
                let client = APIClient(baseURLString: candidate)
                let resp = try await client.healthz()
                healthResult = "连接正常 (\(resp.status) / \(resp.version))"
            } catch {
                healthResult = "连接失败: \(error.localizedDescription)"
            }
        }
    }
}

struct DeviceManagementView: View {
    @ObservedObject var syncEngine: SyncEngine
    @Environment(\.dismiss) private var dismiss

    @State private var pairCodeInput: String = ""
    @State private var bootstrapTokenInput: String = ""
    @State private var actionMessage: String?
    @State private var sasConfirmDevice: DeviceInfo?
    @State private var revokeConfirmDevice: DeviceInfo?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("设备与零知识空间管理")
                    .font(.headline)
                Spacer()
                Button("刷新") {
                    Task {
                        try? await syncEngine.refreshDevices()
                    }
                }
                .disabled(syncEngine.deviceStatus != .active)

                Button("关闭") {
                    dismiss()
                }
            }

            if let err = syncEngine.lastError ?? actionMessage {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .lineLimit(3)
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if syncEngine.vaultId == nil || syncEngine.deviceStatus == nil || syncEngine.deviceStatus == .revoked {
                        uninitializedSection
                    }

                    if syncEngine.deviceStatus == .pending {
                        pendingJoinSection
                    }

                    if syncEngine.deviceStatus == .active {
                        pairingSection
                        pendingApprovalsSection
                        deviceListSection
                    }
                }
                .padding(.vertical, 4)
            }
        }
        .padding(16)
        .frame(width: 460, height: 500)
        .sheet(item: $sasConfirmDevice) { device in
            SASConfirmationSheet(
                device: device,
                sasCode: syncEngine.computeSAS(for: device) ?? "------",
                onConfirm: {
                    Task {
                        do {
                            try await syncEngine.approveDevice(device.deviceId)
                            actionMessage = nil
                        } catch {
                            actionMessage = error.localizedDescription
                        }
                    }
                }
            )
        }
        .sheet(item: $revokeConfirmDevice) { device in
            RevokeConfirmationSheet(device: device) {
                Task {
                    do {
                        try await syncEngine.revokeDevice(device.deviceId)
                        actionMessage = nil
                    } catch {
                        actionMessage = error.localizedDescription
                    }
                }
            }
        }
    }

    private var uninitializedSection: some View {
        GroupBox("初始化或加入空间") {
            VStack(alignment: .leading, spacing: 10) {
                TextField("Bootstrap Token (可选)", text: $bootstrapTokenInput)
                    .textFieldStyle(.roundedBorder)

                Button("初始化新零知识空间 (Bootstrap)") {
                    Task {
                        do {
                            let token = bootstrapTokenInput.trimmingCharacters(in: .whitespacesAndNewlines)
                            try await syncEngine.bootstrapVault(bootstrapToken: token.isEmpty ? nil : token)
                            actionMessage = nil
                        } catch {
                            actionMessage = error.localizedDescription
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(syncEngine.isBusy)

                Divider()

                Text("或使用其他设备的配对码加入：")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                HStack {
                    TextField("输入配对码 (如 ABCD1234)", text: $pairCodeInput)
                        .textFieldStyle(.roundedBorder)
                    Button("加入空间") {
                        Task {
                            do {
                                _ = try await syncEngine.registerWithPairCode(pairCodeInput)
                                syncEngine.startPendingApprovalPolling()
                                actionMessage = nil
                            } catch {
                                actionMessage = error.localizedDescription
                            }
                        }
                    }
                    .disabled(pairCodeInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || syncEngine.isBusy)
                }
            }
            .padding(6)
        }
    }

    private var pendingJoinSection: some View {
        GroupBox("等待批准加入") {
            VStack(alignment: .leading, spacing: 8) {
                Text("请发起配对的设备核验以下 6 位安全码并批准本机：")
                    .font(.caption)
                let sas = syncEngine.pendingPairingSAS ?? SnapBeamCrypto.computeSAS(
                    vaultId: syncEngine.vaultId ?? "",
                    deviceId: syncEngine.identity.deviceId,
                    signPubB64: syncEngine.identity.signPubB64,
                    kxPubB64: syncEngine.identity.kxPubB64
                )
                Text(formatSAS(sas))
                    .font(.system(size: 28, weight: .bold, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.vertical, 6)

                HStack {
                    ProgressView()
                        .controlSize(.small)
                    Text("正在等待批准并接收 EpochKey...")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("立即检查") {
                        Task {
                            try? await syncEngine.refreshMyStatusAndKeys()
                        }
                    }
                }
            }
            .padding(6)
        }
    }

    private var pairingSection: some View {
        GroupBox("添加新设备") {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Button("生成配对码 (5分钟有效)") {
                        Task {
                            do {
                                _ = try await syncEngine.createPairing(ttlSeconds: 300)
                                actionMessage = nil
                            } catch {
                                actionMessage = error.localizedDescription
                            }
                        }
                    }
                    Spacer()
                    if let pairing = syncEngine.activePairing {
                        Text(pairing.pairCode)
                            .font(.system(.title3, design: .monospaced).bold())
                        Button("复制") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(pairing.pairCode, forType: .string)
                        }
                    }
                }
            }
            .padding(6)
        }
    }

    private var pendingApprovalsSection: some View {
        let pending = syncEngine.devices.filter { $0.status == .pending }
        return Group {
            if !pending.isEmpty {
                GroupBox("待审批设备 (\(pending.count))") {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(pending) { device in
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(device.name.isEmpty ? device.deviceId : device.name)
                                        .fontWeight(.medium)
                                    Text("\(device.platform) · SAS: \(formatSAS(syncEngine.computeSAS(for: device) ?? ""))")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button("核验并批准") {
                                    sasConfirmDevice = device
                                }
                                .buttonStyle(.borderedProminent)
                            }
                            Divider()
                        }
                    }
                    .padding(4)
                }
            }
        }
    }

    private var deviceListSection: some View {
        let nonPendingDevices = syncEngine.devices.filter { $0.status != .pending }
        return GroupBox("已登记设备 (\(nonPendingDevices.count)) · Epoch \(syncEngine.currentEpoch)") {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(nonPendingDevices) { device in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(device.name.isEmpty ? device.deviceId : device.name)
                                    .fontWeight(.medium)
                                if device.deviceId == syncEngine.identity.deviceId {
                                    Text("本机")
                                        .font(.caption2)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(Color.accentColor.opacity(0.15))
                                        .clipShape(Capsule())
                                }
                            }
                            Text("\(device.platform) · \(device.status.rawValue)")
                                .font(.caption)
                                .foregroundStyle(device.status == .revoked ? .red : .secondary)
                        }
                        Spacer()
                        if device.status == .active && device.deviceId != syncEngine.identity.deviceId {
                            Button("吊销", role: .destructive) {
                                revokeConfirmDevice = device
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                    if device.id != nonPendingDevices.last?.id {
                        Divider()
                    }
                }
            }
            .padding(4)
        }
    }

    private func formatSAS(_ raw: String) -> String {
        guard raw.count == 6 else { return raw }
        let idx = raw.index(raw.startIndex, offsetBy: 3)
        return "\(raw[..<idx]) \(raw[idx...])"
    }
}

private struct SASConfirmationSheet: View {
    let device: DeviceInfo
    let sasCode: String
    let onConfirm: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 14) {
            Text("核验 6 位安全码 (SAS)")
                .font(.headline)

            Text("请确认待加入设备「\(device.name)」屏幕上显示的安全码与下方完全一致：")
                .font(.subheadline)
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)

            Text(formattedSAS)
                .font(.system(size: 32, weight: .bold, design: .monospaced))
                .padding(.vertical, 8)
                .padding(.horizontal, 16)
                .background(Color.secondary.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 8))

            Text("设备 ID: \(device.deviceId)")
                .font(.caption2)
                .foregroundStyle(.secondary)

            HStack(spacing: 12) {
                Button("取消") {
                    dismiss()
                }
                Button("确认一致并批准") {
                    onConfirm()
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 360)
    }

    private var formattedSAS: String {
        guard sasCode.count == 6 else { return sasCode }
        let idx = sasCode.index(sasCode.startIndex, offsetBy: 3)
        return "\(sasCode[..<idx]) \(sasCode[idx...])"
    }
}

private struct RevokeConfirmationSheet: View {
    let device: DeviceInfo
    let onConfirm: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 14) {
            Text("确认吊销设备")
                .font(.headline)

            Text("确定要吊销「\(device.name)」(\(device.platform)) 吗？系统将立刻轮换 EpochKey 并断开该设备。")
                .font(.subheadline)
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)

            HStack(spacing: 12) {
                Button("取消") {
                    dismiss()
                }
                Button("确认吊销", role: .destructive) {
                    onConfirm()
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 340)
    }
}
