import AppKit
import Foundation
import XCTest
@testable import SnapBeamCore

final class CoreUnitTests: XCTestCase {
    private func makeTempDir() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("snapbeam-test-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    func testKeyStorePermissionsAndPersistence() throws {
        let dir = try makeTempDir().appendingPathComponent("ks", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir.deletingLastPathComponent()) }

        let store = try KeyStore(directoryURL: dir, defaultDeviceName: "UnitTestMac")
        let dirAttrs = try FileManager.default.attributesOfItem(atPath: dir.path)
        let fileAttrs = try FileManager.default.attributesOfItem(atPath: store.identityFileURL.path)

        XCTAssertEqual((dirAttrs[.posixPermissions] as? NSNumber)?.intValue, 0o700)
        XCTAssertEqual((fileAttrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)

        let originalId = store.identity.deviceId
        try store.update { st in
            st.vaultId = "vault-123"
            st.deviceStatus = .active
            st.currentEpoch = 2
            st.epochKeys[1] = "a2V5MQ=="
            st.epochKeys[2] = "a2V5Mg=="
            st.lastSeq = 42
            st.config.serverURL = "http://127.0.0.1:9090"
            st.config.autoSyncClipboard = false
            st.config.defaultTTLHours = 48
        }

        let reloaded = try KeyStore(directoryURL: dir)
        XCTAssertEqual(reloaded.identity.deviceId, originalId)
        XCTAssertEqual(reloaded.state.vaultId, "vault-123")
        XCTAssertEqual(reloaded.state.deviceStatus, .active)
        XCTAssertEqual(reloaded.state.currentEpoch, 2)
        XCTAssertEqual(reloaded.state.epochKeys[1], "a2V5MQ==")
        XCTAssertEqual(reloaded.state.epochKeys[2], "a2V5Mg==")
        XCTAssertEqual(reloaded.state.lastSeq, 42)
        XCTAssertEqual(reloaded.state.config.serverURL, "http://127.0.0.1:9090")
        XCTAssertFalse(reloaded.state.config.autoSyncClipboard)
        XCTAssertEqual(reloaded.state.config.defaultTTLHours, 48)
    }

    func testInboxFileSaveAndFilenameSanitization() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let store = try KeyStore(directoryURL: dir, defaultDeviceName: "UnitTestMac")
        let payload = Data("fake png bytes".utf8)
        let saved = try store.saveInboxFile(
            data: payload,
            timestampMs: 1797414100000,
            originalFilename: "../../etc/passwd?evil=1.png",
            mime: "image/png"
        )
        XCTAssertTrue(saved.path.hasPrefix(store.inboxDirectoryURL.path))
        XCTAssertFalse(saved.lastPathComponent.contains(".."))
        XCTAssertFalse(saved.lastPathComponent.contains("/"))
        XCTAssertEqual(try Data(contentsOf: saved), payload)
    }

    func testBlobThresholdAndTamperRejection() throws {
        let alice = SnapBeamCrypto.generateIdentity(name: "Alice")
        let bob = SnapBeamCrypto.generateIdentity(name: "Bob")
        let epochKey = SnapBeamCrypto.generateSymmetricKey()
        let vaultId = UUID().uuidString.lowercased()

        // > 64KB triggers blob upload mode
        let largeData = Data(repeating: 0x41, count: 70_000)
        let bundle = try SnapBeamCrypto.encryptAndSignSyncItem(
            vaultId: vaultId,
            senderIdentity: alice,
            epoch: 1,
            epochKey: epochKey,
            kind: .file,
            rawContent: largeData,
            mime: "application/octet-stream",
            filename: "large.bin",
            route: .inbox,
            expiresAt: 1797500400000
        )
        XCTAssertTrue(bundle.isBlobUploadRequired)
        XCTAssertFalse(bundle.item.blobId.isEmpty)
        XCTAssertEqual(bundle.item.blobSize, bundle.ciphertext.count)
        XCTAssertTrue(bundle.item.inlinePayload.isEmpty)

        // Valid decrypt succeeds
        let decrypted = try SnapBeamCrypto.verifyAndDecryptSyncItem(
            bundle.item,
            ciphertext: bundle.ciphertext,
            epochKey: epochKey,
            senderSignPubB64: alice.signPubB64
        )
        XCTAssertEqual(decrypted.rawContent, largeData)

        // Wrong sender public key must fail signature check
        XCTAssertThrowsError(
            try SnapBeamCrypto.verifyAndDecryptSyncItem(
                bundle.item,
                ciphertext: bundle.ciphertext,
                epochKey: epochKey,
                senderSignPubB64: bob.signPubB64
            )
        )

        // Tampered ciphertext must fail hash/GCM check
        var tamperedCipher = bundle.ciphertext
        tamperedCipher[tamperedCipher.startIndex] ^= 0xff
        XCTAssertThrowsError(
            try SnapBeamCrypto.verifyAndDecryptSyncItem(
                bundle.item,
                ciphertext: tamperedCipher,
                epochKey: epochKey,
                senderSignPubB64: alice.signPubB64
            )
        )

        // Wrong epoch key must fail GCM decryption
        let wrongKey = SnapBeamCrypto.generateSymmetricKey()
        XCTAssertThrowsError(
            try SnapBeamCrypto.verifyAndDecryptSyncItem(
                bundle.item,
                ciphertext: bundle.ciphertext,
                epochKey: wrongKey,
                senderSignPubB64: alice.signPubB64
            )
        )
    }

    func testDeviceCertChainVerification() throws {
        let vaultId = "vault-chain"
        let root = SnapBeamCrypto.generateIdentity(name: "Root")
        let child = SnapBeamCrypto.generateIdentity(name: "Child")
        let rogue = SnapBeamCrypto.generateIdentity(name: "Rogue")

        let rootCert = try SnapBeamCrypto.signDeviceCert(
            vaultId: vaultId,
            deviceId: root.deviceId,
            platform: "macos",
            signPubB64: root.signPubB64,
            kxPubB64: root.kxPubB64,
            issuerIdentity: root,
            issuedAt: 1000
        )
        let childCert = try SnapBeamCrypto.signDeviceCert(
            vaultId: vaultId,
            deviceId: child.deviceId,
            platform: "android",
            signPubB64: child.signPubB64,
            kxPubB64: child.kxPubB64,
            issuerIdentity: root,
            issuedAt: 2000
        )
        let rogueCert = try SnapBeamCrypto.signDeviceCert(
            vaultId: vaultId,
            deviceId: rogue.deviceId,
            platform: "cli",
            signPubB64: rogue.signPubB64,
            kxPubB64: rogue.kxPubB64,
            issuerIdentity: rogue,
            issuedAt: 3000
        )
        var forgedChildCert = rogueCert
        forgedChildCert.issuerDeviceId = root.deviceId

        let map: [String: DeviceInfo] = [
            root.deviceId: DeviceInfo(
                deviceId: root.deviceId,
                name: root.name,
                platform: "macos",
                status: .active,
                signPub: root.signPubB64,
                kxPub: root.kxPubB64,
                deviceCert: rootCert
            ),
            child.deviceId: DeviceInfo(
                deviceId: child.deviceId,
                name: child.name,
                platform: "android",
                status: .active,
                signPub: child.signPubB64,
                kxPub: child.kxPubB64,
                deviceCert: childCert
            ),
            rogue.deviceId: DeviceInfo(
                deviceId: rogue.deviceId,
                name: rogue.name,
                platform: "cli",
                status: .active,
                signPub: rogue.signPubB64,
                kxPub: rogue.kxPubB64,
                deviceCert: forgedChildCert
            )
        ]

        XCTAssertTrue(SyncEngine.verifyDeviceCertChain(deviceId: root.deviceId, devicesMap: map, vaultId: vaultId))
        XCTAssertTrue(SyncEngine.verifyDeviceCertChain(deviceId: child.deviceId, devicesMap: map, vaultId: vaultId))
        XCTAssertFalse(SyncEngine.verifyDeviceCertChain(deviceId: rogue.deviceId, devicesMap: map, vaultId: vaultId))
    }

    @MainActor
    func testClipboardMonitorSensitiveMarkersAndDeduplication() {
        let pb = InMemoryPasteboard()

        let monitor = ClipboardMonitor(pasteboard: pb, pollInterval: 0.5, suppressionTTL: 10.0)
        var observed: [ClipboardContent] = []
        monitor.onClipboardChanged = { observed.append($0) }

        // 1. Writing text suppresses echo loop
        monitor.writeText("hello-from-remote")
        monitor.pollOnce()
        XCTAssertTrue(observed.isEmpty)
        XCTAssertNil(monitor.readCurrentContent(respectSuppression: true))
        XCTAssertEqual(monitor.readCurrentContent(respectSuppression: false), .text("hello-from-remote"))

        // 2. Normal local copy triggers callback
        pb.clearContents()
        pb.setString("local-copy-1", forType: .string)
        monitor.pollOnce()
        XCTAssertEqual(observed, [.text("local-copy-1")])

        // 3. Sensitive markers must be skipped
        let sensitiveTypes = [
            "org.nspasteboard.ConcealedType",
            "org.nspasteboard.TransientType",
            "org.nspasteboard.AutoGeneratedType",
            "com.agilebits.onepassword"
        ]
        for marker in sensitiveTypes {
            pb.clearContents()
            pb.setString("secret-\(marker)", forType: .string)
            pb.setData(Data(), forType: NSPasteboard.PasteboardType(marker))
            monitor.pollOnce()
        }
        XCTAssertEqual(observed.count, 1)

        // 4. Image write/read roundtrip & TIFF conversion
        let bitmap = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: 4,
            pixelsHigh: 4,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        )!
        let pngData = bitmap.representation(using: .png, properties: [:])!
        let tiffData = bitmap.representation(using: .tiff, properties: [:])!

        // Remote image write is suppressed
        monitor.writeImage(pngData, mime: "image/png")
        monitor.pollOnce()
        XCTAssertEqual(observed.count, 1)

        // Local TIFF copy is read & converted to PNG
        pb.clearContents()
        pb.setData(tiffData, forType: .tiff)
        monitor.pollOnce()
        XCTAssertEqual(observed.count, 2)
        if case .image(let data, let mime, _) = observed[1] {
            XCTAssertEqual(mime, "image/png")
            XCTAssertFalse(data.isEmpty)
        } else {
            XCTFail("Expected image content from TIFF pasteboard")
        }

        // Local public.jpeg write is also readable (AppKit may expose .png/.tiff automatically)
        let jpegData = bitmap.representation(using: .jpeg, properties: [.compressionFactor: 0.9])!
        pb.clearContents()
        pb.setData(jpegData, forType: NSPasteboard.PasteboardType("public.jpeg"))
        monitor.pollOnce()
        XCTAssertEqual(observed.count, 3)
        if case .image(let data, let mime, _) = observed[2] {
            XCTAssertTrue(mime == "image/png" || mime == "image/jpeg")
            XCTAssertFalse(data.isEmpty)
        } else {
            XCTFail("Expected image content from public.jpeg pasteboard")
        }
    }

    @MainActor
    func testSyncEngineRejectsRevokedSenderAndDeletesBurnAfterRead() async throws {
        let dirA = try makeTempDir()
        let dirB = try makeTempDir()
        defer {
            try? FileManager.default.removeItem(at: dirA)
            try? FileManager.default.removeItem(at: dirB)
        }

        let storeA = try KeyStore(directoryURL: dirA, defaultDeviceName: "Mac-A")
        let storeB = try KeyStore(directoryURL: dirB, defaultDeviceName: "Mac-B")

        let server = InMemoryMockServer()
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockURLProtocol.self]
        let session = URLSession(configuration: config)
        let host = "mock-\(UUID().uuidString.lowercased()).local"
        MockURLProtocol.register(host: host, handler: server.handle)
        defer { MockURLProtocol.unregister(host: host) }

        let baseURL = "http://\(host)"
        let engineA = SyncEngine(keyStore: storeA, apiClient: APIClient(baseURLString: baseURL, session: session))
        let engineB = SyncEngine(keyStore: storeB, apiClient: APIClient(baseURLString: baseURL, session: session))

        try await engineA.bootstrapVault(startSync: false)
        let pairing = try await engineA.createPairing()
        let reg = try await engineB.registerWithPairCode(pairing.pairCode)
        _ = try await engineA.refreshDevices()
        try await engineA.approveDevice(reg.deviceId)
        try await engineB.waitForApproval(timeoutSeconds: 5, pollIntervalSeconds: 0.05, startSync: false)

        // Normal item + burn_after_read item from A -> B
        let sentBurn = try await engineA.sendText("secret-burn", route: .clipboard, burnAfterRead: true)
        try await engineB.syncEvents()
        XCTAssertTrue(engineB.items.contains { $0.itemId == sentBurn.itemId && $0.textContent == "secret-burn" })
        XCTAssertTrue(server.deletedItemIds.contains(sentBurn.itemId))

        // Revoke B on A, then verify B's forged/stale item is rejected by A if injected into events
        try await engineA.revokeDevice(storeB.identity.deviceId)
        XCTAssertEqual(engineA.currentEpoch, 2)

        // Inject a stale epoch-1 item signed by revoked B directly into mock server events
        let key1 = try storeB.epochKeyData(for: 1)
        let forged = try SnapBeamCrypto.encryptAndSignSyncItem(
            vaultId: engineA.vaultId!,
            senderIdentity: storeB.identity,
            epoch: 1,
            epochKey: key1,
            kind: .text,
            rawContent: Data("from-revoked".utf8),
            mime: "text/plain; charset=utf-8",
            route: .clipboard,
            expiresAt: Int64(Date().timeIntervalSince1970 * 1000) + 3_600_000
        )
        server.injectItem(forged.item)

        try await engineA.syncEvents()
        XCTAssertFalse(engineA.items.contains { $0.itemId == forged.item.itemId })
    }

    @MainActor
    func testWriteJPEGImageConvertsToPNGWithoutEchoLoop() {
        let pb = InMemoryPasteboard()

        let monitor = ClipboardMonitor(pasteboard: pb, pollInterval: 0.5, suppressionTTL: 10.0)
        var observed: [ClipboardContent] = []
        monitor.onClipboardChanged = { observed.append($0) }

        let bitmap = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: 8,
            pixelsHigh: 8,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        )!
        let jpegData = bitmap.representation(using: .jpeg, properties: [.compressionFactor: 0.9])!
        monitor.writeImage(jpegData, mime: "image/jpeg")

        let writtenPNG = pb.data(forType: .png)
        XCTAssertNotNil(writtenPNG)
        XCTAssertTrue(writtenPNG?.starts(with: [0x89, 0x50, 0x4E, 0x47]) == true)

        monitor.pollOnce()
        XCTAssertTrue(observed.isEmpty)
        if case .image(let readData, let mime, _) = monitor.readCurrentContent(respectSuppression: false) {
            XCTAssertEqual(mime, "image/png")
            XCTAssertTrue(readData.starts(with: [0x89, 0x50, 0x4E, 0x47]))
        } else {
            XCTFail("Expected converted PNG image from pasteboard")
        }
    }

    @MainActor
    func testSyncEngineWritesIncomingInboxImageToClipboard() async throws {
        let dirA = try makeTempDir()
        let dirB = try makeTempDir()
        let pbB = InMemoryPasteboard()
        defer {
            try? FileManager.default.removeItem(at: dirA)
            try? FileManager.default.removeItem(at: dirB)
        }

        let storeA = try KeyStore(directoryURL: dirA, defaultDeviceName: "Android-Mock")
        let storeB = try KeyStore(directoryURL: dirB, defaultDeviceName: "Mac-B")
        let monitorB = ClipboardMonitor(pasteboard: pbB, pollInterval: 0.5, suppressionTTL: 10.0)

        let server = InMemoryMockServer()
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockURLProtocol.self]
        let session = URLSession(configuration: config)
        let host = "mock-img-\(UUID().uuidString.lowercased()).local"
        MockURLProtocol.register(host: host, handler: server.handle)
        defer { MockURLProtocol.unregister(host: host) }

        let baseURL = "http://\(host)"
        let engineA = SyncEngine(keyStore: storeA, apiClient: APIClient(baseURLString: baseURL, session: session))
        let engineB = SyncEngine(keyStore: storeB, apiClient: APIClient(baseURLString: baseURL, session: session))
        engineB.attachClipboardMonitor(monitorB)

        try await engineA.bootstrapVault(startSync: false)
        let pairing = try await engineA.createPairing()
        let reg = try await engineB.registerWithPairCode(pairing.pairCode)
        _ = try await engineA.refreshDevices()
        try await engineA.approveDevice(reg.deviceId)
        try await engineB.waitForApproval(timeoutSeconds: 5, pollIntervalSeconds: 0.05, startSync: false)

        let bitmap = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: 6,
            pixelsHigh: 6,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        )!
        let jpegData = bitmap.representation(using: .jpeg, properties: [.compressionFactor: 0.9])!
        _ = try await engineA.sendImage(jpegData, filename: "shot.jpg", mime: "image/jpeg", route: .inbox)

        try await engineB.syncEvents()
        if case .image(let data, let mime, _) = monitorB.readCurrentContent(respectSuppression: false) {
            XCTAssertEqual(mime, "image/png")
            XCTAssertTrue(data.starts(with: [0x89, 0x50, 0x4E, 0x47]))
        } else {
            XCTFail("Expected incoming inbox image to be written to Mac clipboard")
        }
    }
}

@MainActor
private final class InMemoryPasteboard: PasteboardClient {
    private(set) var changeCount: Int = 0
    private var strings: [NSPasteboard.PasteboardType: String] = [:]
    private var blobs: [NSPasteboard.PasteboardType: Data] = [:]

    var allTypeNames: [String] {
        Array(Set(strings.keys.map(\.rawValue)).union(blobs.keys.map(\.rawValue)))
    }

    func string(forType dataType: NSPasteboard.PasteboardType) -> String? {
        if let value = strings[dataType] {
            return value
        }
        if let data = blobs[dataType] {
            return String(data: data, encoding: .utf8)
        }
        return nil
    }

    func data(forType dataType: NSPasteboard.PasteboardType) -> Data? {
        if let data = blobs[dataType] {
            return data
        }
        if let value = strings[dataType] {
            return Data(value.utf8)
        }
        return nil
    }

    func clearContents() {
        strings.removeAll()
        blobs.removeAll()
        changeCount += 1
    }

    func setString(_ string: String, forType dataType: NSPasteboard.PasteboardType) {
        strings[dataType] = string
        blobs[dataType] = Data(string.utf8)
    }

    func setData(_ data: Data, forType dataType: NSPasteboard.PasteboardType) {
        blobs[dataType] = data
    }

    func writeRepresentations(_ representations: [(NSPasteboard.PasteboardType, Data)]) {
        for (type, data) in representations {
            blobs[type] = data
        }
    }
}

private final class MockURLProtocol: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    private static var handlers: [String: (URLRequest) throws -> (Int, Data)] = [:]

    static func register(host: String, handler: @escaping (URLRequest) throws -> (Int, Data)) {
        lock.lock()
        handlers[host] = handler
        lock.unlock()
    }

    static func unregister(host: String) {
        lock.lock()
        handlers.removeValue(forKey: host)
        lock.unlock()
    }

    override class func canInit(with request: URLRequest) -> Bool {
        guard let host = request.url?.host else { return false }
        lock.lock()
        let exists = handlers[host] != nil
        lock.unlock()
        return exists
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let host = request.url?.host else { return }
        Self.lock.lock()
        let handler = Self.handlers[host]
        Self.lock.unlock()
        guard let handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotFindHost))
            return
        }
        do {
            let (status, data) = try handler(request)
            let resp = HTTPURLResponse(
                url: request.url!,
                statusCode: status,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": "application/json"]
            )!
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

private final class InMemoryMockServer: @unchecked Sendable {
    private let lock = NSLock()
    private var vaultId: String = ""
    private var currentEpoch: Int = 1
    private var devices: [String: DeviceInfo] = [:]
    private var wraps: [KeyWrap] = []
    private var events: [SyncEvent] = []
    private var seq: Int64 = 0
    private var pairingCodes: [String: String] = [:]
    private(set) var deletedItemIds: Set<String> = []

    func injectItem(_ item: SyncItem) {
        lock.lock()
        defer { lock.unlock() }
        seq += 1
        let data = try! JSONEncoder().encode(item)
        let payload = try! JSONDecoder().decode(JSONValue.self, from: data)
        events.append(SyncEvent(seq: seq, type: .itemCreated, vaultId: vaultId, createdAt: 1000, payload: payload))
    }

    func handle(_ request: URLRequest) throws -> (Int, Data) {
        lock.lock()
        defer { lock.unlock() }

        let url = request.url!
        let path = url.path
        let method = request.httpMethod ?? "GET"
        let bodyData = readBody(request)
        let enc = JSONEncoder()
        let dec = JSONDecoder()

        if path == "/v1/vaults/bootstrap" && method == "POST" {
            let req = try dec.decode(BootstrapRequest.self, from: bodyData)
            vaultId = req.vaultId
            currentEpoch = 1
            devices[req.device.deviceId] = DeviceInfo(
                deviceId: req.device.deviceId,
                name: req.device.name,
                platform: req.device.platform,
                status: .active,
                signPub: req.device.signPub,
                kxPub: req.device.kxPub,
                deviceCert: req.deviceCert
            )
            wraps.append(req.keyWrap)
            let resp = ["vault_id": vaultId, "device_id": req.device.deviceId, "current_epoch": 1] as [String: Any]
            return (201, try JSONSerialization.data(withJSONObject: resp))
        }

        if path == "/v1/vaults/\(vaultId)/pairings" && method == "POST" {
            let code = "PAIR1234"
            pairingCodes[code] = vaultId
            let resp: [String: Any] = ["pair_code": code, "vault_id": vaultId, "expires_at": Int64(Date().timeIntervalSince1970 * 1000) + 300_000]
            return (201, try JSONSerialization.data(withJSONObject: resp))
        }

        if path == "/v1/devices/register" && method == "POST" {
            let req = try dec.decode(RegisterDeviceRequest.self, from: bodyData)
            XCTAssertTrue(SnapBeamCrypto.verifyRegisterRequest(req))
            let sas = SnapBeamCrypto.computeSAS(vaultId: vaultId, deviceId: req.deviceId, signPubB64: req.signPub, kxPubB64: req.kxPub)
            devices[req.deviceId] = DeviceInfo(
                deviceId: req.deviceId,
                name: req.name,
                platform: req.platform,
                status: .pending,
                signPub: req.signPub,
                kxPub: req.kxPub,
                sasCode: sas
            )
            let resp: [String: Any] = ["vault_id": vaultId, "device_id": req.deviceId, "status": "pending", "sas_code": sas]
            return (201, try JSONSerialization.data(withJSONObject: resp))
        }

        if path == "/v1/devices/me/status" && method == "GET" {
            let caller = request.value(forHTTPHeaderField: "X-SnapBeam-Device") ?? ""
            let dev = devices[caller]!
            let myWraps = wraps.filter { $0.targetDeviceId == caller }
            let obj: [String: Any] = [
                "vault_id": vaultId,
                "device_id": caller,
                "status": dev.status.rawValue,
                "current_epoch": currentEpoch,
                "device_cert": dev.deviceCert.flatMap { try? JSONSerialization.jsonObject(with: enc.encode($0)) } ?? NSNull(),
                "key_wraps": try JSONSerialization.jsonObject(with: enc.encode(myWraps))
            ]
            return (200, try JSONSerialization.data(withJSONObject: obj))
        }

        if path == "/v1/devices" && method == "GET" {
            let obj: [String: Any] = [
                "vault_id": vaultId,
                "current_epoch": currentEpoch,
                "devices": try JSONSerialization.jsonObject(with: enc.encode(Array(devices.values)))
            ]
            return (200, try JSONSerialization.data(withJSONObject: obj))
        }

        if path.hasPrefix("/v1/devices/") && path.hasSuffix("/approve") && method == "POST" {
            let targetId = path.split(separator: "/")[2]
            let req = try dec.decode(ApproveDeviceRequest.self, from: bodyData)
            var dev = devices[String(targetId)]!
            dev.status = .active
            dev.deviceCert = req.deviceCert
            devices[String(targetId)] = dev
            wraps.append(req.keyWrap)
            let obj: [String: Any] = ["device_id": String(targetId), "status": "active", "current_epoch": currentEpoch]
            return (200, try JSONSerialization.data(withJSONObject: obj))
        }

        if path.hasPrefix("/v1/devices/") && path.hasSuffix("/revoke") && method == "POST" {
            let targetId = String(path.split(separator: "/")[2])
            let req = try dec.decode(RevokeDeviceRequest.self, from: bodyData)
            currentEpoch = req.revoke.newEpoch
            if var dev = devices[targetId] {
                dev.status = .revoked
                devices[targetId] = dev
            }
            wraps.append(contentsOf: req.keyWraps)
            let obj: [String: Any] = ["revoked_device_id": targetId, "current_epoch": currentEpoch]
            return (200, try JSONSerialization.data(withJSONObject: obj))
        }

        if path == "/v1/items" && method == "POST" {
            let item = try dec.decode(SyncItem.self, from: bodyData)
            seq += 1
            let payload = try dec.decode(JSONValue.self, from: bodyData)
            events.append(SyncEvent(seq: seq, type: .itemCreated, vaultId: vaultId, createdAt: 1000, payload: payload))
            let obj: [String: Any] = ["item_id": item.itemId, "seq": seq, "created_at": 1000]
            return (201, try JSONSerialization.data(withJSONObject: obj))
        }

        if path == "/v1/events" && method == "GET" {
            let afterStr = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first(where: { $0.name == "after" })?.value ?? "0"
            let after = Int64(afterStr) ?? 0
            let filtered = events.filter { $0.seq > after }
            let obj: [String: Any] = [
                "latest_seq": seq,
                "events": try JSONSerialization.jsonObject(with: enc.encode(filtered))
            ]
            return (200, try JSONSerialization.data(withJSONObject: obj))
        }

        if path.hasPrefix("/v1/items/") && method == "DELETE" {
            let itemId = String(path.split(separator: "/").last!)
            deletedItemIds.insert(itemId)
            let obj: [String: Any] = ["deleted": true, "item_id": itemId]
            return (200, try JSONSerialization.data(withJSONObject: obj))
        }

        return (404, Data("{\"error\":{\"code\":\"not_found\",\"message\":\"not found\"}}".utf8))
    }

    private func readBody(_ request: URLRequest) -> Data {
        if let body = request.httpBody { return body }
        guard let stream = request.httpBodyStream else { return Data() }
        stream.open()
        defer { stream.close() }
        var data = Data()
        let bufSize = 4096
        let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: bufSize)
        defer { buffer.deallocate() }
        while stream.hasBytesAvailable {
            let read = stream.read(buffer, maxLength: bufSize)
            if read <= 0 { break }
            data.append(buffer, count: read)
        }
        return data
    }
}
