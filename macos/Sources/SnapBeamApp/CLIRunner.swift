import Foundation
import SnapBeamCore

public enum CLIRunner {
    public static func runSynchronously(arguments: [String]) -> Int32 {
        var exitCode: Int32 = 1
        var finished = false
        Task { @MainActor in
            exitCode = await run(arguments: arguments)
            finished = true
            CFRunLoopStop(CFRunLoopGetMain())
        }
        while !finished {
            RunLoop.main.run(mode: .default, before: Date(timeIntervalSinceNow: 0.05))
        }
        return exitCode
    }

    @MainActor
    public static func run(arguments: [String]) async -> Int32 {
        let parsed = parseArguments(arguments)

        if let smokeURL = parsed.smokeTestURL ?? (parsed.isHeadless && parsed.serverURL != nil && !parsed.isBootstrap ? parsed.serverURL : nil) {
            return await runSmokeTest(
                serverURL: smokeURL,
                dataDir: parsed.dataDir,
                bootstrapToken: parsed.bootstrapToken
            )
        }

        if parsed.isBootstrap {
            return await runBootstrap(
                serverURL: parsed.serverURL,
                dataDir: parsed.dataDir,
                bootstrapToken: parsed.bootstrapToken
            )
        }

        if parsed.isCreatePairing {
            return await runCreatePairing(
                serverURL: parsed.serverURL,
                dataDir: parsed.dataDir,
                ttlSeconds: parsed.ttlSeconds ?? 300
            )
        }

        if parsed.isDevices {
            return await runDevices(serverURL: parsed.serverURL, dataDir: parsed.dataDir)
        }

        if let targetDeviceId = parsed.approveDeviceId {
            return await runApprove(
                deviceId: targetDeviceId,
                serverURL: parsed.serverURL,
                dataDir: parsed.dataDir
            )
        }

        if let text = parsed.sendText {
            return await runSendText(
                text: text,
                burnAfterRead: parsed.burnAfterRead,
                serverURL: parsed.serverURL,
                dataDir: parsed.dataDir
            )
        }

        if parsed.isSync {
            return await runSync(serverURL: parsed.serverURL, dataDir: parsed.dataDir)
        }

        return await runHeadlessCheck(dataDir: parsed.dataDir, serverURL: parsed.serverURL)
    }

    private struct ParsedArgs {
        var smokeTestURL: String?
        var serverURL: String?
        var dataDir: String?
        var bootstrapToken: String?
        var ttlSeconds: Int?
        var approveDeviceId: String?
        var sendText: String?
        var burnAfterRead: Bool = false
        var isHeadless: Bool = false
        var isBootstrap: Bool = false
        var isCreatePairing: Bool = false
        var isDevices: Bool = false
        var isSync: Bool = false
    }

    private static func parseArguments(_ args: [String]) -> ParsedArgs {
        var result = ParsedArgs()
        var idx = 0
        while idx < args.count {
            let arg = args[idx]
            switch arg {
            case "--smoke-test":
                if idx + 1 < args.count && !args[idx + 1].hasPrefix("--") {
                    result.smokeTestURL = args[idx + 1]
                    idx += 2
                } else {
                    idx += 1
                }
            case "--server":
                if idx + 1 < args.count {
                    result.serverURL = args[idx + 1]
                    idx += 2
                } else {
                    idx += 1
                }
            case "--data-dir":
                if idx + 1 < args.count {
                    result.dataDir = args[idx + 1]
                    idx += 2
                } else {
                    idx += 1
                }
            case "--bootstrap-token":
                if idx + 1 < args.count {
                    result.bootstrapToken = args[idx + 1]
                    idx += 2
                } else {
                    idx += 1
                }
            case "--ttl":
                if idx + 1 < args.count, let v = Int(args[idx + 1]) {
                    result.ttlSeconds = v
                    idx += 2
                } else {
                    idx += 1
                }
            case "--bootstrap":
                result.isBootstrap = true
                idx += 1
            case "--create-pairing":
                result.isCreatePairing = true
                idx += 1
            case "--devices":
                result.isDevices = true
                idx += 1
            case "--approve":
                if idx + 1 < args.count {
                    result.approveDeviceId = args[idx + 1]
                    idx += 2
                } else {
                    idx += 1
                }
            case "--send-text":
                if idx + 1 < args.count {
                    result.sendText = args[idx + 1]
                    idx += 2
                } else {
                    idx += 1
                }
            case "--burn":
                result.burnAfterRead = true
                idx += 1
            case "--sync":
                result.isSync = true
                idx += 1
            case "--headless":
                result.isHeadless = true
                idx += 1
            default:
                idx += 1
            }
        }
        return result
    }

    @MainActor
    private static func makeEngine(dataDir: String?, serverURL: String?) throws -> (KeyStore, SyncEngine) {
        let dirURL = dataDir.map { URL(fileURLWithPath: $0, isDirectory: true) } ?? KeyStore.defaultDirectoryURL
        let store = try KeyStore(directoryURL: dirURL)
        if let serverURL, !serverURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let trimmed = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
            try store.update { $0.config.serverURL = trimmed }
        }
        let engine = SyncEngine(keyStore: store)
        return (store, engine)
    }

    @MainActor
    private static func runBootstrap(
        serverURL: String?,
        dataDir: String?,
        bootstrapToken: String?
    ) async -> Int32 {
        do {
            let (store, engine) = try makeEngine(dataDir: dataDir, serverURL: serverURL)
            try await engine.bootstrapVault(bootstrapToken: bootstrapToken, startSync: false)
            let st = store.state
            print("vault_id=\(st.vaultId ?? "") device_id=\(st.identity.deviceId) current_epoch=\(st.currentEpoch) server=\(st.config.serverURL)")
            return 0
        } catch {
            fputs("[SnapBeam bootstrap] ERROR: \(error.localizedDescription)\n", stderr)
            return 1
        }
    }

    @MainActor
    private static func runCreatePairing(
        serverURL: String?,
        dataDir: String?,
        ttlSeconds: Int
    ) async -> Int32 {
        do {
            let (_, engine) = try makeEngine(dataDir: dataDir, serverURL: serverURL)
            let pairing = try await engine.createPairing(ttlSeconds: ttlSeconds)
            print("pair_code=\(pairing.pairCode) vault_id=\(pairing.vaultId) expires_at=\(pairing.expiresAt)")
            return 0
        } catch {
            fputs("[SnapBeam create-pairing] ERROR: \(error.localizedDescription)\n", stderr)
            return 1
        }
    }

    @MainActor
    private static func runDevices(serverURL: String?, dataDir: String?) async -> Int32 {
        do {
            let (_, engine) = try makeEngine(dataDir: dataDir, serverURL: serverURL)
            let list = try await engine.refreshDevices()
            for dev in list {
                let sas = engine.computeSAS(for: dev) ?? dev.sasCode ?? ""
                print("device_id=\(dev.deviceId) name=\(dev.name) platform=\(dev.platform) status=\(dev.status.rawValue) sas=\(sas)")
            }
            return 0
        } catch {
            fputs("[SnapBeam devices] ERROR: \(error.localizedDescription)\n", stderr)
            return 1
        }
    }

    @MainActor
    private static func runApprove(
        deviceId: String,
        serverURL: String?,
        dataDir: String?
    ) async -> Int32 {
        do {
            let (_, engine) = try makeEngine(dataDir: dataDir, serverURL: serverURL)
            try await engine.approveDevice(deviceId)
            print("approved device_id=\(deviceId) current_epoch=\(engine.currentEpoch)")
            return 0
        } catch {
            fputs("[SnapBeam approve] ERROR: \(error.localizedDescription)\n", stderr)
            return 1
        }
    }

    @MainActor
    private static func runSendText(
        text: String,
        burnAfterRead: Bool,
        serverURL: String?,
        dataDir: String?
    ) async -> Int32 {
        do {
            let (_, engine) = try makeEngine(dataDir: dataDir, serverURL: serverURL)
            let item = try await engine.sendText(text, route: .clipboard, burnAfterRead: burnAfterRead)
            print("sent item_id=\(item.itemId) seq=\(item.seq) epoch=\(item.epoch) burn=\(item.burnAfterRead)")
            return 0
        } catch {
            fputs("[SnapBeam send-text] ERROR: \(error.localizedDescription)\n", stderr)
            return 1
        }
    }

    @MainActor
    private static func runSync(serverURL: String?, dataDir: String?) async -> Int32 {
        do {
            let (_, engine) = try makeEngine(dataDir: dataDir, serverURL: serverURL)
            try await engine.refreshMyStatusAndKeys()
            try await engine.syncEvents()
            print("synced items=\(engine.items.count) epoch=\(engine.currentEpoch)")
            for item in engine.items {
                let preview = item.textContent ?? item.localFilePath ?? "<\(item.rawContent.count) bytes>"
                print("item_id=\(item.itemId) seq=\(item.seq) sender=\(item.senderName) kind=\(item.kind.rawValue) text=\(preview)")
            }
            return 0
        } catch {
            fputs("[SnapBeam sync] ERROR: \(error.localizedDescription)\n", stderr)
            return 1
        }
    }

    @MainActor
    private static func runHeadlessCheck(dataDir: String?, serverURL: String?) async -> Int32 {
        do {
            let (store, _) = try makeEngine(dataDir: dataDir, serverURL: serverURL)
            let state = store.state
            let effectiveServer = serverURL ?? state.config.serverURL
            print("[SnapBeam headless] device_id=\(state.identity.deviceId) vault_id=\(state.vaultId ?? "none") status=\(state.deviceStatus?.rawValue ?? "uninitialized") epoch=\(state.currentEpoch) server=\(effectiveServer)")
            if let serverURL, !serverURL.isEmpty {
                let api = APIClient(baseURLString: serverURL)
                let health = try await api.healthz()
                print("[SnapBeam headless] healthz status=\(health.status) version=\(health.version)")
            }
            return 0
        } catch {
            fputs("[SnapBeam headless] ERROR: \(error.localizedDescription)\n", stderr)
            return 1
        }
    }

    @MainActor
    private static func runSmokeTest(
        serverURL: String,
        dataDir: String?,
        bootstrapToken: String?
    ) async -> Int32 {
        let baseURL: URL
        let cleanupTemp: Bool
        if let dataDir, !dataDir.isEmpty {
            baseURL = URL(fileURLWithPath: dataDir, isDirectory: true)
            cleanupTemp = false
        } else {
            baseURL = FileManager.default.temporaryDirectory
                .appendingPathComponent("snapbeam-smoke-\(UUID().uuidString.lowercased())", isDirectory: true)
            cleanupTemp = true
        }

        defer {
            if cleanupTemp {
                try? FileManager.default.removeItem(at: baseURL)
            }
        }

        do {
            try FileManager.default.createDirectory(at: baseURL, withIntermediateDirectories: true)
            let aliceDir = baseURL.appendingPathComponent("alice", isDirectory: true)
            let bobDir = baseURL.appendingPathComponent("bob", isDirectory: true)

            let aliceStore = try KeyStore(directoryURL: aliceDir, defaultDeviceName: "Smoke-Mac-A")
            let bobStore = try KeyStore(directoryURL: bobDir, defaultDeviceName: "Smoke-Mac-B")

            try aliceStore.update { $0.config.serverURL = serverURL }
            try bobStore.update { $0.config.serverURL = serverURL }

            let alice = SyncEngine(keyStore: aliceStore)
            let bob = SyncEngine(keyStore: bobStore)

            print("[1/9] Checking /healthz on \(serverURL)...")
            let health = try await alice.apiClient.healthz()
            guard health.status == "ok" else {
                throw NSError(domain: "SmokeTest", code: 1, userInfo: [NSLocalizedDescriptionKey: "Unexpected health status: \(health.status)"])
            }

            print("[2/9] Bootstrapping vault on Device A...")
            try await alice.bootstrapVault(bootstrapToken: bootstrapToken, startSync: true)
            guard alice.deviceStatus == .active, let vaultId = alice.vaultId else {
                throw NSError(domain: "SmokeTest", code: 2, userInfo: [NSLocalizedDescriptionKey: "Bootstrap failed"])
            }
            print("      vault_id=\(vaultId) epoch=\(alice.currentEpoch)")

            print("[3/9] Creating pairing code on Device A...")
            let pairing = try await alice.createPairing(ttlSeconds: 300)
            print("      pair_code=\(pairing.pairCode)")

            print("[4/9] Registering Device B with pair code...")
            let reg = try await bob.registerWithPairCode(pairing.pairCode)
            print("      bob_device_id=\(reg.deviceId) sas_code=\(reg.sasCode)")

            print("[5/9] Verifying pending device & SAS match on Device A...")
            let devices = try await alice.refreshDevices()
            guard let pendingBob = devices.first(where: { $0.deviceId == bob.identity.deviceId && $0.status == .pending }) else {
                throw NSError(domain: "SmokeTest", code: 3, userInfo: [NSLocalizedDescriptionKey: "Device B not found in pending devices"])
            }
            let aliceSAS = alice.computeSAS(for: pendingBob)
            guard aliceSAS == reg.sasCode else {
                throw NSError(domain: "SmokeTest", code: 4, userInfo: [NSLocalizedDescriptionKey: "SAS mismatch: alice=\(aliceSAS ?? "nil") bob=\(reg.sasCode)"])
            }

            print("[6/9] Approving Device B...")
            try await alice.approveDevice(bob.identity.deviceId)

            print("[7/9] Polling approval & unwrapping EpochKey on Device B...")
            try await bob.waitForApproval(timeoutSeconds: 15, pollIntervalSeconds: 0.3, startSync: true)
            let aliceKey1 = try aliceStore.epochKeyData(for: 1)
            let bobKey1 = try bobStore.epochKeyData(for: 1)
            guard aliceKey1 == bobKey1 else {
                throw NSError(domain: "SmokeTest", code: 5, userInfo: [NSLocalizedDescriptionKey: "Unwrapped EpochKey mismatch"])
            }

            print("[8/9] Testing E2EE text + >64KB blob image + burn_after_read sync...")
            let expectedText = "SnapBeam Smoke Text \(UUID().uuidString)"
            let sentText = try await alice.sendText(expectedText, route: .clipboard)
            try await bob.syncEvents()
            guard let recvText = bob.items.first(where: { $0.itemId == sentText.itemId }),
                  recvText.textContent == expectedText else {
                throw NSError(domain: "SmokeTest", code: 6, userInfo: [NSLocalizedDescriptionKey: "Device B failed to receive/decrypt text item"])
            }

            // >64KB payload to trigger PUT /v1/blobs/{id} and GET /v1/blobs/{id}
            var largeBytes = Data(count: 80_000)
            largeBytes.withUnsafeMutableBytes { buf in
                guard let base = buf.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                for i in 0 ..< 80_000 {
                    base[i] = UInt8((i * 31 + 7) & 0xff)
                }
            }
            let sentImage = try await bob.sendImage(largeBytes, filename: "smoke_large.png", mime: "image/png", route: .inbox)
            try await alice.syncEvents()
            guard let recvImage = alice.items.first(where: { $0.itemId == sentImage.itemId }),
                  recvImage.rawContent == largeBytes,
                  let savedPath = recvImage.localFilePath,
                  FileManager.default.fileExists(atPath: savedPath) else {
                throw NSError(domain: "SmokeTest", code: 7, userInfo: [NSLocalizedDescriptionKey: "Device A failed to receive/decrypt large blob image to inbox"])
            }

            let burnText = try await alice.sendText("burn-secret", route: .clipboard, burnAfterRead: true)
            try await bob.syncEvents()
            guard bob.items.contains(where: { $0.itemId == burnText.itemId }) else {
                throw NSError(domain: "SmokeTest", code: 8, userInfo: [NSLocalizedDescriptionKey: "Device B failed to receive burn_after_read item"])
            }

            print("[9/9] Revoking Device B & rotating epoch to 2...")
            try await alice.revokeDevice(bob.identity.deviceId)
            guard alice.currentEpoch == 2 else {
                throw NSError(domain: "SmokeTest", code: 9, userInfo: [NSLocalizedDescriptionKey: "Expected epoch 2 after revoke, got \(alice.currentEpoch)"])
            }

            do {
                _ = try await bob.sendText("should fail after revoke")
                throw NSError(domain: "SmokeTest", code: 10, userInfo: [NSLocalizedDescriptionKey: "Revoked Device B unexpectedly succeeded in sending item"])
            } catch SyncEngineError.deviceRevoked {
                // Expected
            }

            let postRevokeText = try await alice.sendText("epoch-2-secret", route: .clipboard)
            guard postRevokeText.epoch == 2 else {
                throw NSError(domain: "SmokeTest", code: 11, userInfo: [NSLocalizedDescriptionKey: "Post-revoke item did not use epoch 2"])
            }

            alice.stop()
            bob.stop()
            print("[SnapBeam SmokeTest] ALL 9 CHECKS PASSED!")
            return 0
        } catch {
            fputs("[SnapBeam SmokeTest] FAILED: \(error.localizedDescription)\n", stderr)
            return 1
        }
    }
}
