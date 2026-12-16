import AppKit
import SnapBeamCore
import SwiftUI

struct MenuBarView: View {
    @ObservedObject var syncEngine: SyncEngine
    @ObservedObject var clipboardMonitor: ClipboardMonitor

    @State private var showDevicesSheet = false
    @State private var showSettingsSheet = false
    @State private var statusBanner: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            headerView

            Divider()

            controlsView

            if let banner = statusBanner ?? syncEngine.lastError {
                Text(banner)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .lineLimit(2)
                    .padding(.horizontal, 2)
            }

            Divider()

            historyListView

            Divider()

            footerView
        }
        .padding(12)
        .frame(width: 400, height: 500)
        .sheet(isPresented: $showDevicesSheet) {
            DeviceManagementView(syncEngine: syncEngine)
        }
        .sheet(isPresented: $showSettingsSheet) {
            SettingsView(syncEngine: syncEngine)
        }
    }

    private var headerView: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(statusColor)
                .frame(width: 9, height: 9)

            VStack(alignment: .leading, spacing: 1) {
                Text("SnapBeam")
                    .font(.headline)
                Text(statusSummaryText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Button("设备管理") {
                showDevicesSheet = true
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            Button {
                showSettingsSheet = true
            } label: {
                Image(systemName: "gearshape")
            }
            .buttonStyle(.borderless)
            .help("设置")
        }
    }

    private var controlsView: some View {
        HStack {
            Button {
                pushCurrentClipboard()
            } label: {
                Label("推送当前剪贴板", systemImage: "paperplane.fill")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .disabled(syncEngine.deviceStatus != .active)

            Spacer()

            Toggle("自动同步", isOn: $syncEngine.autoSyncClipboard)
                .toggleStyle(.switch)
                .controlSize(.small)
        }
    }

    private var historyListView: some View {
        Group {
            if syncEngine.items.isEmpty {
                VStack(spacing: 6) {
                    Spacer()
                    Image(systemName: "tray")
                        .font(.title2)
                        .foregroundStyle(.secondary)
                    Text(syncEngine.deviceStatus == .active ? "暂无同步记录" : "请先点击「设备管理」初始化或加入空间")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 8) {
                        ForEach(syncEngine.items) { item in
                            HistoryItemRow(
                                item: item,
                                onCopyContent: { copyItemContent(item) },
                                onCopyPath: {
                                    if let path = item.localFilePath {
                                        clipboardMonitor.writeText(path)
                                    }
                                },
                                onOpenFolder: {
                                    if let path = item.localFilePath {
                                        let url = URL(fileURLWithPath: path)
                                        NSWorkspace.shared.activateFileViewerSelecting([url])
                                    }
                                },
                                onDelete: {
                                    Task {
                                        do {
                                            try await syncEngine.deleteItem(item.itemId)
                                            statusBanner = nil
                                        } catch {
                                            statusBanner = error.localizedDescription
                                        }
                                    }
                                }
                            )
                        }
                    }
                }
            }
        }
    }

    private var footerView: some View {
        HStack {
            Button("同步最新") {
                Task {
                    try? await syncEngine.syncEvents()
                }
            }
            .controlSize(.small)
            .disabled(syncEngine.deviceStatus != .active)

            Spacer()

            Button("退出") {
                syncEngine.stop()
                clipboardMonitor.stop()
                NSApplication.shared.terminate(nil)
            }
            .controlSize(.small)
        }
    }

    private var statusColor: Color {
        if syncEngine.deviceStatus == .revoked {
            return .red
        }
        switch syncEngine.connectionState {
        case .connected: return .green
        case .connecting: return .orange
        case .disconnected: return syncEngine.deviceStatus == .active ? .yellow : .gray
        }
    }

    private var statusSummaryText: String {
        switch syncEngine.deviceStatus {
        case .none:
            return "未初始化空间"
        case .pending:
            return "等待批准加入"
        case .revoked:
            return "设备已被吊销"
        case .active:
            switch syncEngine.connectionState {
            case .connected: return "已连接 · Epoch \(syncEngine.currentEpoch)"
            case .connecting: return "连接中 · Epoch \(syncEngine.currentEpoch)"
            case .disconnected: return "离线 · Epoch \(syncEngine.currentEpoch)"
            }
        }
    }

    private func pushCurrentClipboard() {
        statusBanner = nil
        guard let content = clipboardMonitor.readCurrentContent(
            respectSuppression: false,
            ignoreSensitiveMarkers: false
        ) else {
            statusBanner = "剪贴板为空或受敏感类型保护"
            return
        }
        Task {
            do {
                switch content {
                case .text(let text):
                    _ = try await syncEngine.sendText(text, route: .clipboard)
                case .image(let data, let mime, let filename):
                    _ = try await syncEngine.sendImage(data, filename: filename, mime: mime, route: .clipboard)
                }
            } catch {
                statusBanner = error.localizedDescription
            }
        }
    }

    private func copyItemContent(_ item: DecryptedItem) {
        if let text = item.textContent {
            clipboardMonitor.writeText(text)
        } else if item.kind == .image {
            clipboardMonitor.writeImage(item.rawContent, mime: item.meta.mime)
        } else if let path = item.localFilePath {
            clipboardMonitor.writeText(path)
        }
    }
}

private struct HistoryItemRow: View {
    let item: DecryptedItem
    let onCopyContent: () -> Void
    let onCopyPath: () -> Void
    let onOpenFolder: () -> Void
    let onDelete: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: iconName)
                    .foregroundStyle(.secondary)
                Text(item.isOutgoing ? "本机发出" : item.senderName)
                    .font(.caption.bold())
                if item.burnAfterRead {
                    Text("阅后即焚")
                        .font(.caption2)
                        .padding(.horizontal, 4)
                        .padding(.vertical, 1)
                        .background(Color.orange.opacity(0.2))
                        .clipShape(Capsule())
                }
                Spacer()
                Text(formattedTime)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            if let text = item.textContent {
                Text(text)
                    .font(.callout)
                    .lineLimit(3)
                    .textSelection(.enabled)
            } else if item.kind == .image, let nsImage = NSImage(data: item.rawContent) {
                HStack(spacing: 8) {
                    Image(nsImage: nsImage)
                        .resizable()
                        .aspectRatio(contentMode: .fit)
                        .frame(maxWidth: 120, maxHeight: 64)
                        .clipShape(RoundedRectangle(cornerRadius: 4))
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.meta.filename.isEmpty ? "图片" : item.meta.filename)
                            .font(.caption)
                        Text(ByteCountFormatter.string(fromByteCount: Int64(item.rawContent.count), countStyle: .file))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
            } else {
                Text("\(item.meta.filename.isEmpty ? "文件" : item.meta.filename) (\(ByteCountFormatter.string(fromByteCount: Int64(item.rawContent.count), countStyle: .file)))")
                    .font(.callout)
            }

            HStack(spacing: 8) {
                Button("复制内容", action: onCopyContent)
                if item.localFilePath != nil {
                    Button("复制路径", action: onCopyPath)
                    Button("打开目录", action: onOpenFolder)
                }
                Spacer()
                Button("删除", role: .destructive, action: onDelete)
            }
            .buttonStyle(.bordered)
            .controlSize(.mini)
        }
        .padding(8)
        .background(Color.secondary.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private var iconName: String {
        switch item.kind {
        case .text: return "doc.text"
        case .image: return "photo"
        case .file: return "doc"
        }
    }

    private var formattedTime: String {
        let date = Date(timeIntervalSince1970: Double(item.createdAt) / 1000.0)
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        return formatter.string(from: date)
    }
}
