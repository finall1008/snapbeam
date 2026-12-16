import AppKit
import Foundation
import SnapBeamCore
import SwiftUI

@main
enum SnapBeamEntry {
    private static let cliFlags: Set<String> = [
        "--smoke-test",
        "--headless",
        "--bootstrap",
        "--create-pairing",
        "--devices",
        "--approve",
        "--send-text",
        "--sync",
    ]

    static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.contains(where: { cliFlags.contains($0) }) {
            let exitCode = CLIRunner.runSynchronously(arguments: args)
            Foundation.exit(exitCode)
        } else {
            SnapBeamMenuBarApp.main()
        }
    }
}

struct SnapBeamMenuBarApp: App {
    @StateObject private var container = AppContainer()

    var body: some Scene {
        MenuBarExtra {
            MenuBarView(
                syncEngine: container.syncEngine,
                clipboardMonitor: container.clipboardMonitor
            )
            .onAppear {
                container.ensureStarted()
            }
        } label: {
            Label("SnapBeam", systemImage: menuBarIconName)
        }
        .menuBarExtraStyle(.window)
    }

    private var menuBarIconName: String {
        if container.syncEngine.deviceStatus == .revoked {
            return "exclamationmark.triangle.fill"
        }
        switch container.syncEngine.connectionState {
        case .connected:
            return "bolt.horizontal.circle.fill"
        case .connecting:
            return "arrow.triangle.2.circlepath.circle"
        case .disconnected:
            return "bolt.horizontal.circle"
        }
    }
}

@MainActor
final class AppContainer: ObservableObject {
    let keyStore: KeyStore
    let syncEngine: SyncEngine
    let clipboardMonitor: ClipboardMonitor
    private var started = false

    init() {
        NSApplication.shared.setActivationPolicy(.accessory)
        do {
            let store = try KeyStore()
            let engine = SyncEngine(keyStore: store)
            let monitor = ClipboardMonitor()
            engine.attachClipboardMonitor(monitor)
            self.keyStore = store
            self.syncEngine = engine
            self.clipboardMonitor = monitor
            DispatchQueue.main.async { [weak self] in
                self?.ensureStarted()
            }
        } catch {
            fatalError("Failed to initialize SnapBeam KeyStore: \(error)")
        }
    }

    func ensureStarted() {
        guard !started else { return }
        started = true
        clipboardMonitor.start()
        syncEngine.start()
    }
}
