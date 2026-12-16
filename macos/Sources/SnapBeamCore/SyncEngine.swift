import Foundation

public enum SyncEngineError: Error, LocalizedError, Sendable {
    case notInitialized
    case notActive(DeviceStatus?)
    case deviceNotFound(String)
    case deviceNotPending(String)
    case untrustedOrRevokedDevice(String)
    case invalidDeviceCert(String)
    case invalidKeyWrap(String)
    case keyMismatch(String)
    case pairingTimedOut
    case deviceRevoked
    case missingPayload(String)

    public var errorDescription: String? {
        switch self {
        case .notInitialized:
            return "Vault is not initialized"
        case .notActive(let status):
            return "Device is not active (status: \(status?.rawValue ?? "uninitialized"))"
        case .deviceNotFound(let id):
            return "Device not found: \(id)"
        case .deviceNotPending(let id):
            return "Device is not in pending state: \(id)"
        case .untrustedOrRevokedDevice(let id):
            return "Rejected item or wrap from untrusted or revoked device: \(id)"
        case .invalidDeviceCert(let id):
            return "Invalid DeviceCert chain for device: \(id)"
        case .invalidKeyWrap(let reason):
            return "Invalid KeyWrap: \(reason)"
        case .keyMismatch(let id):
            return "Public key mismatch for known device: \(id)"
        case .pairingTimedOut:
            return "Timed out waiting for pairing approval"
        case .deviceRevoked:
            return "Current device has been revoked"
        case .missingPayload(let id):
            return "Missing payload or blob for item: \(id)"
        }
    }
}

@MainActor
public final class SyncEngine: ObservableObject {
    public let keyStore: KeyStore
    public let apiClient: APIClient
    private let webSocketClient: WebSocketClient

    @Published public private(set) var connectionState: ConnectionState = .disconnected
    @Published public private(set) var deviceStatus: DeviceStatus?
    @Published public private(set) var vaultId: String?
    @Published public private(set) var currentEpoch: Int = 0
    @Published public private(set) var devices: [DeviceInfo] = []
    @Published public private(set) var items: [DecryptedItem] = []
    @Published public private(set) var activePairing: CreatePairingResponse?
    @Published public private(set) var pendingPairingSAS: String?
    @Published public private(set) var lastError: String?
    @Published public private(set) var isBusy: Bool = false

    @Published public var serverURL: String {
        didSet {
            guard oldValue != serverURL else { return }
            apiClient.baseURLString = serverURL
            try? keyStore.update { $0.config.serverURL = serverURL }
        }
    }

    @Published public var autoSyncClipboard: Bool {
        didSet {
            guard oldValue != autoSyncClipboard else { return }
            try? keyStore.update { $0.config.autoSyncClipboard = autoSyncClipboard }
        }
    }

    @Published public var defaultTTLHours: Int {
        didSet {
            guard oldValue != defaultTTLHours else { return }
            try? keyStore.update { $0.config.defaultTTLHours = defaultTTLHours }
        }
    }

    public weak var clipboardMonitor: ClipboardMonitor?

    private var processedItemIds: Set<String> = []
    private var inFlightItemTasks: [String: Task<Void, Error>] = [:]
    private var burnDeletedItemIds: Set<String> = []
    private var isSyncingEvents = false
    private var needsResyncEvents = false
    private var syncWaiters: [CheckedContinuation<Void, Error>] = []
    private var pollingTask: Task<Void, Never>?

    public init(keyStore: KeyStore, apiClient: APIClient? = nil) {
        self.keyStore = keyStore
        let state = keyStore.state
        let client = apiClient ?? APIClient(baseURLString: state.config.serverURL)
        self.apiClient = client
        self.webSocketClient = WebSocketClient(apiClient: client)

        self.serverURL = state.config.serverURL
        self.autoSyncClipboard = state.config.autoSyncClipboard
        self.defaultTTLHours = state.config.defaultTTLHours
        self.vaultId = state.vaultId
        self.deviceStatus = state.deviceStatus
        self.currentEpoch = state.currentEpoch
        self.devices = Array(state.knownDevices.values).sorted { ($0.createdAt ?? 0) < ($1.createdAt ?? 0) }
    }

    public var identity: DeviceIdentity {
        keyStore.identity
    }

    public func attachClipboardMonitor(_ monitor: ClipboardMonitor) {
        self.clipboardMonitor = monitor
        monitor.onClipboardChanged = { [weak self] content in
            guard let self else { return }
            Task { @MainActor in
                guard self.autoSyncClipboard, self.deviceStatus == .active else { return }
                do {
                    switch content {
                    case .text(let str):
                        _ = try await self.sendText(str, route: .clipboard)
                    case .image(let data, let mime, let filename):
                        _ = try await self.sendImage(
                            data,
                            filename: filename,
                            mime: mime,
                            route: .clipboard
                        )
                    }
                } catch {
                    self.lastError = error.localizedDescription
                }
            }
        }
    }

    // MARK: - Lifecycle & Connection

    public func start() {
        let state = keyStore.state
        guard state.vaultId != nil else { return }
        if state.deviceStatus == .active {
            connectWebSocket()
            Task {
                await syncOnStartup()
            }
        } else if state.deviceStatus == .pending {
            startPendingApprovalPolling()
        }
    }

    public func stop() {
        pollingTask?.cancel()
        pollingTask = nil
        webSocketClient.stop()
        connectionState = .disconnected
    }

    private func syncOnStartup() async {
        do {
            try await refreshMyStatusAndKeys()
            try await refreshDevices()
            try await syncEvents()
        } catch {
            handleError(error)
        }
    }

    public func connectWebSocket() {
        guard keyStore.state.deviceStatus == .active else { return }
        let store = self.keyStore
        webSocketClient.start(
            identityProvider: { store.identity },
            onStateChange: { [weak self] newState in
                Task { @MainActor in
                    self?.connectionState = newState
                }
            },
            onEvent: { [weak self] event in
                Task { @MainActor in
                    await self?.handleIncomingEvent(event)
                }
            },
            onReconnectSync: { [weak self] in
                Task { @MainActor in
                    do {
                        try await self?.refreshDevices()
                        try await self?.syncKeyWraps()
                        try await self?.syncEvents()
                    } catch {
                        self?.handleError(error)
                    }
                }
            }
        )
    }

    // MARK: - Vault Bootstrap & Pairing

    public func bootstrapVault(
        vaultId customVaultId: String? = nil,
        bootstrapToken: String? = nil,
        startSync: Bool = true
    ) async throws {
        isBusy = true
        defer { isBusy = false }
        lastError = nil

        let newVaultId = (customVaultId?.isEmpty == false ? customVaultId! : UUID().uuidString.lowercased())
        let epoch = 1
        let epochKey = SnapBeamCrypto.generateSymmetricKey()
        let me = keyStore.identity
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)

        let selfCert = try SnapBeamCrypto.signDeviceCert(
            vaultId: newVaultId,
            deviceId: me.deviceId,
            platform: me.platform,
            signPubB64: me.signPubB64,
            kxPubB64: me.kxPubB64,
            issuerIdentity: me,
            issuedAt: nowMs
        )

        let selfWrap = try SnapBeamCrypto.wrapEpochKey(
            epochKey: epochKey,
            vaultId: newVaultId,
            epoch: epoch,
            senderIdentity: me,
            targetDeviceId: me.deviceId,
            targetKxPubB64: me.kxPubB64
        )

        let req = BootstrapRequest(
            vaultId: newVaultId,
            device: BootstrapDevice(
                deviceId: me.deviceId,
                name: me.name,
                platform: me.platform,
                signPub: me.signPubB64,
                kxPub: me.kxPubB64
            ),
            deviceCert: selfCert,
            keyWrap: selfWrap
        )

        let resp = try await apiClient.bootstrap(request: req, bootstrapToken: bootstrapToken)

        let selfInfo = DeviceInfo(
            deviceId: me.deviceId,
            name: me.name,
            platform: me.platform,
            status: .active,
            signPub: me.signPubB64,
            kxPub: me.kxPubB64,
            sasCode: SnapBeamCrypto.computeSAS(
                vaultId: resp.vaultId,
                deviceId: me.deviceId,
                signPubB64: me.signPubB64,
                kxPubB64: me.kxPubB64
            ),
            createdAt: nowMs,
            deviceCert: selfCert
        )

        try keyStore.update { state in
            state.vaultId = resp.vaultId
            state.deviceStatus = .active
            state.currentEpoch = resp.currentEpoch
            state.epochKeys = [epoch: epochKey.base64EncodedString()]
            state.knownDevices = [me.deviceId: selfInfo]
            state.localDeviceCert = selfCert
            state.lastSeq = 0
            state.pendingPairCode = nil
        }

        syncPublishedFromKeyStore()
        items.removeAll()
        processedItemIds.removeAll()

        if startSync {
            connectWebSocket()
            _ = try? await refreshDevices()
        }
    }

    @discardableResult
    public func createPairing(ttlSeconds: Int = 300) async throws -> CreatePairingResponse {
        guard let vaultId = keyStore.state.vaultId else {
            throw SyncEngineError.notInitialized
        }
        guard keyStore.state.deviceStatus == .active else {
            throw SyncEngineError.notActive(keyStore.state.deviceStatus)
        }
        let resp = try await withRevokeCheck {
            try await apiClient.createPairing(vaultId: vaultId, ttlSeconds: ttlSeconds, identity: keyStore.identity)
        }
        activePairing = resp
        return resp
    }

    @discardableResult
    public func registerWithPairCode(_ pairCode: String) async throws -> RegisterDeviceResponse {
        isBusy = true
        defer { isBusy = false }
        lastError = nil

        let trimmed = pairCode.trimmingCharacters(in: .whitespacesAndNewlines)
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        let req = try SnapBeamCrypto.signRegisterRequest(
            pairCode: trimmed,
            identity: keyStore.identity,
            issuedAt: nowMs
        )
        let resp = try await apiClient.registerDevice(request: req)

        let expectedSAS = SnapBeamCrypto.computeSAS(
            vaultId: resp.vaultId,
            deviceId: keyStore.identity.deviceId,
            signPubB64: keyStore.identity.signPubB64,
            kxPubB64: keyStore.identity.kxPubB64
        )
        guard expectedSAS == resp.sasCode else {
            throw SyncEngineError.keyMismatch(keyStore.identity.deviceId)
        }

        try keyStore.update { state in
            state.vaultId = resp.vaultId
            state.deviceStatus = resp.status
            state.pendingPairCode = trimmed
            state.lastSeq = 0
            state.epochKeys = [:]
            state.knownDevices = [:]
        }

        syncPublishedFromKeyStore()
        pendingPairingSAS = resp.sasCode
        return resp
    }

    public func joinWithPairCode(
        _ pairCode: String,
        timeoutSeconds: TimeInterval = 300,
        pollIntervalSeconds: TimeInterval = 1.5,
        startSync: Bool = true
    ) async throws {
        _ = try await registerWithPairCode(pairCode)
        try await waitForApproval(
            timeoutSeconds: timeoutSeconds,
            pollIntervalSeconds: pollIntervalSeconds,
            startSync: startSync
        )
    }

    public func waitForApproval(
        timeoutSeconds: TimeInterval = 300,
        pollIntervalSeconds: TimeInterval = 1.5,
        startSync: Bool = true
    ) async throws {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while Date() < deadline {
            try Task.checkCancellation()
            let statusResp = try await apiClient.getMyStatus(identity: keyStore.identity)
            if statusResp.status == .revoked {
                try keyStore.update { $0.deviceStatus = .revoked }
                syncPublishedFromKeyStore()
                throw SyncEngineError.deviceRevoked
            }
            if statusResp.status == .active {
                try await completeActivation(statusResp: statusResp, startSync: startSync)
                return
            }
            try await Task.sleep(nanoseconds: UInt64(pollIntervalSeconds * 1_000_000_000))
        }
        throw SyncEngineError.pairingTimedOut
    }

    public func startPendingApprovalPolling() {
        pollingTask?.cancel()
        pollingTask = Task { [weak self] in
            guard let self else { return }
            do {
                try await self.waitForApproval(timeoutSeconds: 600, pollIntervalSeconds: 2.0, startSync: true)
            } catch is CancellationError {
                return
            } catch {
                self.handleError(error)
            }
        }
    }

    private func completeActivation(statusResp: DeviceStatusResponse, startSync: Bool) async throws {
        let deviceList = try await withRevokeCheck {
            try await apiClient.listDevices(identity: keyStore.identity)
        }
        try mergeTrustedDevices(deviceList.devices, vaultId: statusResp.vaultId)

        let wrapsToProcess: [KeyWrap]
        if !statusResp.keyWraps.isEmpty {
            wrapsToProcess = statusResp.keyWraps
        } else {
            let wrapsResp = try await withRevokeCheck {
                try await apiClient.getKeyWraps(epoch: nil, identity: keyStore.identity)
            }
            wrapsToProcess = wrapsResp.keyWraps
        }

        if let myCert = statusResp.deviceCert {
            let validSelf = verifySingleCert(myCert, vaultId: statusResp.vaultId, known: keyStore.state.knownDevices)
            guard validSelf else {
                throw SyncEngineError.invalidDeviceCert(keyStore.identity.deviceId)
            }
        }

        try unwrapAndPersistKeyWraps(wrapsToProcess, vaultId: statusResp.vaultId, serverEpoch: statusResp.currentEpoch)

        try keyStore.update { state in
            state.vaultId = statusResp.vaultId
            state.deviceStatus = .active
            state.currentEpoch = max(state.currentEpoch, statusResp.currentEpoch)
            state.localDeviceCert = statusResp.deviceCert
            state.pendingPairCode = nil
        }

        pendingPairingSAS = nil
        syncPublishedFromKeyStore()

        if startSync {
            connectWebSocket()
            try await syncEvents()
        }
    }

    // MARK: - Devices, Approval & Revocation

    @discardableResult
    public func refreshDevices() async throws -> [DeviceInfo] {
        guard let vaultId = keyStore.state.vaultId else {
            throw SyncEngineError.notInitialized
        }
        let resp = try await withRevokeCheck {
            try await apiClient.listDevices(identity: keyStore.identity)
        }
        try mergeTrustedDevices(resp.devices, vaultId: vaultId)
        try keyStore.update { state in
            state.currentEpoch = max(state.currentEpoch, resp.currentEpoch)
        }
        syncPublishedFromKeyStore()
        return self.devices
    }

    public func refreshMyStatusAndKeys() async throws {
        let statusResp = try await apiClient.getMyStatus(identity: keyStore.identity)
        if statusResp.status == .revoked {
            try keyStore.update { $0.deviceStatus = .revoked }
            syncPublishedFromKeyStore()
            stop()
            throw SyncEngineError.deviceRevoked
        }
        if statusResp.status == .active {
            try await refreshDevices()
            if !statusResp.keyWraps.isEmpty {
                try unwrapAndPersistKeyWraps(
                    statusResp.keyWraps,
                    vaultId: statusResp.vaultId,
                    serverEpoch: statusResp.currentEpoch
                )
            }
            try await syncKeyWraps()
        }
    }

    public func syncKeyWraps(epoch: Int? = nil) async throws {
        guard let vaultId = keyStore.state.vaultId else {
            throw SyncEngineError.notInitialized
        }
        let wrapsResp = try await withRevokeCheck {
            try await apiClient.getKeyWraps(epoch: epoch, identity: keyStore.identity)
        }
        if !wrapsResp.keyWraps.isEmpty {
            let missingSenders = wrapsResp.keyWraps.contains { keyStore.state.knownDevices[$0.senderDeviceId] == nil }
            if missingSenders {
                _ = try await refreshDevices()
            }
            try unwrapAndPersistKeyWraps(
                wrapsResp.keyWraps,
                vaultId: vaultId,
                serverEpoch: wrapsResp.currentEpoch
            )
        }
        syncPublishedFromKeyStore()
    }

    public func approveDevice(_ deviceId: String) async throws {
        isBusy = true
        defer { isBusy = false }
        lastError = nil

        guard let vaultId = keyStore.state.vaultId else {
            throw SyncEngineError.notInitialized
        }
        guard keyStore.state.deviceStatus == .active else {
            throw SyncEngineError.notActive(keyStore.state.deviceStatus)
        }

        _ = try await refreshDevices()
        guard let target = keyStore.state.knownDevices[deviceId] else {
            throw SyncEngineError.deviceNotFound(deviceId)
        }
        guard target.status == .pending else {
            throw SyncEngineError.deviceNotPending(deviceId)
        }

        let epoch = keyStore.state.currentEpoch
        let epochKey = try keyStore.epochKeyData(for: epoch)
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)

        let cert = try SnapBeamCrypto.signDeviceCert(
            vaultId: vaultId,
            deviceId: target.deviceId,
            platform: target.platform,
            signPubB64: target.signPub,
            kxPubB64: target.kxPub,
            issuerIdentity: keyStore.identity,
            issuedAt: nowMs
        )

        let wrap = try SnapBeamCrypto.wrapEpochKey(
            epochKey: epochKey,
            vaultId: vaultId,
            epoch: epoch,
            senderIdentity: keyStore.identity,
            targetDeviceId: target.deviceId,
            targetKxPubB64: target.kxPub
        )

        _ = try await withRevokeCheck {
            try await apiClient.approveDevice(
                deviceId: deviceId,
                request: ApproveDeviceRequest(deviceCert: cert, keyWrap: wrap),
                identity: keyStore.identity
            )
        }
        activePairing = nil
        _ = try await refreshDevices()
    }

    public func revokeDevice(_ targetDeviceId: String) async throws {
        isBusy = true
        defer { isBusy = false }
        lastError = nil

        guard let vaultId = keyStore.state.vaultId else {
            throw SyncEngineError.notInitialized
        }
        guard keyStore.state.deviceStatus == .active else {
            throw SyncEngineError.notActive(keyStore.state.deviceStatus)
        }

        _ = try await refreshDevices()
        let state = keyStore.state
        guard state.knownDevices[targetDeviceId] != nil else {
            throw SyncEngineError.deviceNotFound(targetDeviceId)
        }

        let newEpoch = state.currentEpoch + 1
        let newEpochKey = SnapBeamCrypto.generateSymmetricKey()
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)

        let revokeStmt = try SnapBeamCrypto.signRevokeStatement(
            vaultId: vaultId,
            targetDeviceId: targetDeviceId,
            newEpoch: newEpoch,
            issuerIdentity: keyStore.identity,
            issuedAt: nowMs
        )

        let remainingActive = state.knownDevices.values.filter {
            $0.status == .active && $0.deviceId != targetDeviceId
        }

        var wraps: [KeyWrap] = []
        wraps.reserveCapacity(remainingActive.count)
        for member in remainingActive {
            if member.deviceId != keyStore.identity.deviceId {
                guard Self.verifyDeviceCertChain(deviceId: member.deviceId, devicesMap: state.knownDevices, vaultId: vaultId) else {
                    throw SyncEngineError.invalidDeviceCert(member.deviceId)
                }
            }
            let wrap = try SnapBeamCrypto.wrapEpochKey(
                epochKey: newEpochKey,
                vaultId: vaultId,
                epoch: newEpoch,
                senderIdentity: keyStore.identity,
                targetDeviceId: member.deviceId,
                targetKxPubB64: member.kxPub
            )
            wraps.append(wrap)
        }

        let resp = try await withRevokeCheck {
            try await apiClient.revokeDevice(
                deviceId: targetDeviceId,
                request: RevokeDeviceRequest(revoke: revokeStmt, keyWraps: wraps),
                identity: keyStore.identity
            )
        }

        try keyStore.update { st in
            st.currentEpoch = resp.currentEpoch
            st.epochKeys[newEpoch] = newEpochKey.base64EncodedString()
            if var revokedInfo = st.knownDevices[targetDeviceId] {
                revokedInfo.status = .revoked
                st.knownDevices[targetDeviceId] = revokedInfo
            }
        }

        if targetDeviceId == keyStore.identity.deviceId {
            try keyStore.update { $0.deviceStatus = .revoked }
            stop()
        } else {
            _ = try? await refreshDevices()
        }
        syncPublishedFromKeyStore()
    }

    public func computeSAS(for device: DeviceInfo) -> String? {
        guard let vaultId = keyStore.state.vaultId else { return device.sasCode }
        return SnapBeamCrypto.computeSAS(
            vaultId: vaultId,
            deviceId: device.deviceId,
            signPubB64: device.signPub,
            kxPubB64: device.kxPub
        )
    }

    // MARK: - Sending Items

    @discardableResult
    public func sendText(
        _ text: String,
        originApp: String = "dev.finall.snapbeam",
        route: ItemRoute = .clipboard,
        burnAfterRead: Bool = false,
        ttlHours: Int? = nil
    ) async throws -> DecryptedItem {
        let data = Data(text.utf8)
        return try await sendRawContent(
            data: data,
            kind: .text,
            mime: "text/plain; charset=utf-8",
            filename: "",
            originApp: originApp,
            route: route,
            burnAfterRead: burnAfterRead,
            ttlHours: ttlHours
        )
    }

    @discardableResult
    public func sendImage(
        _ imageData: Data,
        filename: String = "clipboard.png",
        mime: String = "image/png",
        originApp: String = "dev.finall.snapbeam",
        route: ItemRoute = .inbox,
        burnAfterRead: Bool = false,
        ttlHours: Int? = nil
    ) async throws -> DecryptedItem {
        return try await sendRawContent(
            data: imageData,
            kind: .image,
            mime: mime,
            filename: filename,
            originApp: originApp,
            route: route,
            burnAfterRead: burnAfterRead,
            ttlHours: ttlHours
        )
    }

    @discardableResult
    public func sendFile(
        url: URL,
        originApp: String = "dev.finall.snapbeam",
        route: ItemRoute = .inbox,
        burnAfterRead: Bool = false,
        ttlHours: Int? = nil
    ) async throws -> DecryptedItem {
        let data = try Data(contentsOf: url)
        let filename = url.lastPathComponent
        let mime = Self.inferMimeType(forFilename: filename)
        let kind: ItemKind = mime.hasPrefix("image/") ? .image : .file
        return try await sendRawContent(
            data: data,
            kind: kind,
            mime: mime,
            filename: filename,
            originApp: originApp,
            route: route,
            burnAfterRead: burnAfterRead,
            ttlHours: ttlHours
        )
    }

    private func sendRawContent(
        data: Data,
        kind: ItemKind,
        mime: String,
        filename: String,
        originApp: String,
        route: ItemRoute,
        burnAfterRead: Bool,
        ttlHours: Int?
    ) async throws -> DecryptedItem {
        lastError = nil
        let state = keyStore.state
        guard let vaultId = state.vaultId else {
            throw SyncEngineError.notInitialized
        }
        guard state.deviceStatus == .active else {
            throw SyncEngineError.notActive(state.deviceStatus)
        }

        let epoch = state.currentEpoch
        let epochKey = try keyStore.epochKeyData(for: epoch)
        let effectiveTTLHours = max(1, ttlHours ?? state.config.defaultTTLHours)
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        let expiresAt = nowMs + Int64(effectiveTTLHours) * 3_600_000

        let bundle = try SnapBeamCrypto.encryptAndSignSyncItem(
            vaultId: vaultId,
            senderIdentity: state.identity,
            epoch: epoch,
            epochKey: epochKey,
            kind: kind,
            rawContent: data,
            mime: mime,
            filename: filename,
            originApp: originApp,
            route: route,
            burnAfterRead: burnAfterRead,
            expiresAt: expiresAt
        )

        if bundle.isBlobUploadRequired {
            _ = try await withRevokeCheck {
                try await apiClient.uploadBlob(
                    blobId: bundle.item.blobId,
                    ciphertext: bundle.ciphertext,
                    expiresAt: expiresAt,
                    identity: state.identity
                )
            }
        }

        let createResp = try await withRevokeCheck {
            try await apiClient.createItem(bundle.item, identity: state.identity)
        }

        let decrypted = DecryptedItem(
            itemId: bundle.item.itemId,
            vaultId: vaultId,
            senderDeviceId: state.identity.deviceId,
            senderName: state.identity.name,
            epoch: epoch,
            seq: createResp.seq,
            kind: kind,
            meta: bundle.meta,
            rawContent: data,
            localFilePath: nil,
            createdAt: createResp.createdAt,
            expiresAt: expiresAt,
            burnAfterRead: burnAfterRead,
            isOutgoing: true
        )

        processedItemIds.insert(decrypted.itemId)
        insertOrUpdateItem(decrypted)
        return decrypted
    }

    // MARK: - Event Sync & Item Decryption

    public func syncEvents(limit: Int = 100) async throws {
        if isSyncingEvents {
            needsResyncEvents = true
            try await withCheckedThrowingContinuation { continuation in
                syncWaiters.append(continuation)
            }
            return
        }
        isSyncingEvents = true
        do {
            repeat {
                let waitersForThisPass = syncWaiters
                syncWaiters.removeAll()
                needsResyncEvents = false
                do {
                    try await performSyncEventsPass(limit: limit)
                    waitersForThisPass.forEach { $0.resume() }
                } catch {
                    waitersForThisPass.forEach { $0.resume(throwing: error) }
                    throw error
                }
            } while needsResyncEvents
            isSyncingEvents = false
        } catch {
            isSyncingEvents = false
            let remaining = syncWaiters
            syncWaiters.removeAll()
            needsResyncEvents = false
            remaining.forEach { $0.resume(throwing: error) }
            throw error
        }
    }

    private func performSyncEventsPass(limit: Int) async throws {
        while true {
            let after = keyStore.state.lastSeq
            let resp = try await withRevokeCheck {
                try await apiClient.getEvents(after: after, limit: limit, identity: keyStore.identity)
            }
            if resp.events.isEmpty {
                if resp.latestSeq > after {
                    try keyStore.update { $0.lastSeq = max($0.lastSeq, resp.latestSeq) }
                }
                break
            }
            for event in resp.events {
                await handleIncomingEvent(event, advanceLastSeqSequentially: false)
            }
            let maxBatchSeq = resp.events.map(\.seq).max() ?? after
            if maxBatchSeq > after {
                try keyStore.update { $0.lastSeq = max($0.lastSeq, maxBatchSeq) }
            }
            if resp.events.count < limit {
                break
            }
        }
    }

    public func deleteItem(_ itemId: String) async throws {
        let alreadyBurned = burnDeletedItemIds.remove(itemId) != nil
        if !alreadyBurned {
            do {
                _ = try await withRevokeCheck {
                    try await apiClient.deleteItem(itemId: itemId, identity: keyStore.identity)
                }
            } catch SnapBeamAPIError.httpError(let statusCode, _, _) where statusCode == 404 {
                // Already deleted on server
            }
        }
        items.removeAll { $0.itemId == itemId }
    }

    public func handleIncomingEvent(_ event: SyncEvent, advanceLastSeqSequentially: Bool = true) async {
        do {
            switch event.type {
            case .itemCreated:
                let syncItem = try event.decodePayload(SyncItem.self)
                try await processIncomingSyncItem(syncItem, seq: event.seq, createdAt: event.createdAt)
            case .itemDeleted:
                if let payload = try? event.decodePayload(ItemDeletedPayload.self),
                   !burnDeletedItemIds.contains(payload.itemId) {
                    items.removeAll { $0.itemId == payload.itemId }
                }
            case .devicePending:
                _ = try? await refreshDevices()
            case .deviceApproved:
                _ = try? await refreshDevices()
                try? await syncKeyWraps()
            case .deviceRevoked:
                if let revokedId = event.payload?["target_device_id"]?.stringValue
                    ?? event.payload?["revoked_device_id"]?.stringValue
                    ?? event.payload?["device_id"]?.stringValue,
                   revokedId == keyStore.identity.deviceId {
                    try? keyStore.update { $0.deviceStatus = .revoked }
                    syncPublishedFromKeyStore()
                    stop()
                    lastError = SyncEngineError.deviceRevoked.localizedDescription
                    return
                }
                _ = try? await refreshDevices()
                try? await syncKeyWraps()
            case .epochRotated:
                try? await syncKeyWraps()
                _ = try? await refreshDevices()
            case .unknown:
                break
            }

            if advanceLastSeqSequentially {
                let currentSeq = keyStore.state.lastSeq
                if event.seq == currentSeq + 1 {
                    try? keyStore.update { $0.lastSeq = max($0.lastSeq, event.seq) }
                } else if event.seq > currentSeq + 1 {
                    Task { [weak self] in
                        try? await self?.syncEvents()
                    }
                }
            }
        } catch {
            handleError(error)
        }
    }

    private func processIncomingSyncItem(_ item: SyncItem, seq: Int64, createdAt: Int64) async throws {
        guard let myVaultId = keyStore.state.vaultId, item.vaultId == myVaultId else { return }

        if processedItemIds.contains(item.itemId) || burnDeletedItemIds.contains(item.itemId) {
            return
        }

        if let existingTask = inFlightItemTasks[item.itemId] {
            try await existingTask.value
            return
        }

        let task = Task { @MainActor in
            try await self.performProcessIncomingSyncItem(item, vaultId: myVaultId, seq: seq, createdAt: createdAt)
        }
        inFlightItemTasks[item.itemId] = task
        defer {
            if inFlightItemTasks[item.itemId] != nil {
                inFlightItemTasks.removeValue(forKey: item.itemId)
            }
        }
        try await task.value
    }

    private func performProcessIncomingSyncItem(_ item: SyncItem, vaultId myVaultId: String, seq: Int64, createdAt: Int64) async throws {
        if processedItemIds.contains(item.itemId) || burnDeletedItemIds.contains(item.itemId) {
            return
        }

        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        if item.expiresAt > 0 && nowMs > item.expiresAt {
            return
        }

        let isSelf = item.senderDeviceId == keyStore.identity.deviceId

        // Verify sender device trust and certificate
        var known = keyStore.state.knownDevices
        if known[item.senderDeviceId] == nil {
            _ = try? await refreshDevices()
            known = keyStore.state.knownDevices
        }

        let senderSignPub: String
        let senderName: String

        if isSelf {
            senderSignPub = keyStore.identity.signPubB64
            senderName = keyStore.identity.name
        } else {
            guard let senderDevice = known[item.senderDeviceId] else {
                throw SyncEngineError.untrustedOrRevokedDevice(item.senderDeviceId)
            }
            guard senderDevice.status == .active else {
                throw SyncEngineError.untrustedOrRevokedDevice(item.senderDeviceId)
            }
            guard Self.verifyDeviceCertChain(deviceId: senderDevice.deviceId, devicesMap: known, vaultId: myVaultId) else {
                throw SyncEngineError.invalidDeviceCert(senderDevice.deviceId)
            }
            senderSignPub = senderDevice.signPub
            senderName = senderDevice.name.isEmpty ? senderDevice.deviceId : senderDevice.name
        }

        // Verify SyncItem Ed25519 signature BEFORE fetching blob or decrypting
        guard SnapBeamCrypto.verifySyncItemSignature(item, senderSignPubB64: senderSignPub) else {
            throw CryptoError.invalidSignature
        }

        // Fetch ciphertext
        let ciphertext: Data
        if !item.blobId.isEmpty {
            ciphertext = try await withRevokeCheck {
                try await apiClient.downloadBlob(blobId: item.blobId, identity: keyStore.identity)
            }
        } else if !item.inlinePayload.isEmpty {
            ciphertext = try SnapBeamCrypto.decodeBase64(item.inlinePayload, label: "inline_payload")
        } else {
            throw SyncEngineError.missingPayload(item.itemId)
        }

        // Lookup EpochKey (refresh key wraps once if missing)
        var epochKey: Data
        do {
            epochKey = try keyStore.epochKeyData(for: item.epoch)
        } catch {
            try await syncKeyWraps(epoch: item.epoch)
            epochKey = try keyStore.epochKeyData(for: item.epoch)
        }

        let (meta, rawContent) = try SnapBeamCrypto.verifyAndDecryptSyncItem(
            item,
            ciphertext: ciphertext,
            epochKey: epochKey,
            senderSignPubB64: senderSignPub
        )

        var localFilePath: String?
        if !isSelf && (item.kind == .image || item.kind == .file || meta.route == .inbox) {
            let savedURL = try keyStore.saveInboxFile(
                data: rawContent,
                timestampMs: createdAt > 0 ? createdAt : nowMs,
                originalFilename: meta.filename,
                mime: meta.mime
            )
            localFilePath = savedURL.path
        }

        let decrypted = DecryptedItem(
            itemId: item.itemId,
            vaultId: item.vaultId,
            senderDeviceId: item.senderDeviceId,
            senderName: senderName,
            epoch: item.epoch,
            seq: seq,
            kind: item.kind,
            meta: meta,
            rawContent: rawContent,
            localFilePath: localFilePath,
            createdAt: createdAt,
            expiresAt: item.expiresAt,
            burnAfterRead: item.burnAfterRead || meta.burnAfterRead,
            isOutgoing: isSelf
        )

        processedItemIds.insert(item.itemId)
        insertOrUpdateItem(decrypted)

        // Deliver to clipboard only for incoming non-self items
        if !isSelf && autoSyncClipboard, let monitor = clipboardMonitor {
            if item.kind == .text && meta.route == .clipboard, let text = decrypted.textContent {
                monitor.writeText(text)
            } else if item.kind == .image && (meta.route == .clipboard || meta.route == .inbox) {
                monitor.writeImage(rawContent, mime: meta.mime)
            }
        }

        // Burn after read: delete from server after successful decryption by receiver
        if !isSelf && (item.burnAfterRead || meta.burnAfterRead) {
            burnDeletedItemIds.insert(item.itemId)
            _ = try? await apiClient.deleteItem(itemId: item.itemId, identity: keyStore.identity)
        }
    }

    // MARK: - Trust & KeyWrap Verification Helpers

    private func mergeTrustedDevices(_ fetched: [DeviceInfo], vaultId: String) throws {
        try keyStore.update { state in
            var map = state.knownDevices
            for remote in fetched {
                if let existing = map[remote.deviceId] {
                    // Protect against unexpected key mutation on an already-known device
                    if existing.signPub != remote.signPub || existing.kxPub != remote.kxPub {
                        continue
                    }
                    var updated = remote
                    if updated.deviceCert == nil {
                        updated.deviceCert = existing.deviceCert
                    }
                    map[remote.deviceId] = updated
                } else {
                    map[remote.deviceId] = remote
                }
            }
            // Also ensure local self identity remains tracked
            if let selfCert = state.localDeviceCert, map[state.identity.deviceId]?.deviceCert == nil {
                map[state.identity.deviceId] = DeviceInfo(
                    deviceId: state.identity.deviceId,
                    name: state.identity.name,
                    platform: state.identity.platform,
                    status: state.deviceStatus ?? .active,
                    signPub: state.identity.signPubB64,
                    kxPub: state.identity.kxPubB64,
                    sasCode: SnapBeamCrypto.computeSAS(
                        vaultId: vaultId,
                        deviceId: state.identity.deviceId,
                        signPubB64: state.identity.signPubB64,
                        kxPubB64: state.identity.kxPubB64
                    ),
                    createdAt: map[state.identity.deviceId]?.createdAt,
                    deviceCert: selfCert
                )
            }
            state.knownDevices = map
        }
    }

    private func unwrapAndPersistKeyWraps(
        _ wraps: [KeyWrap],
        vaultId: String,
        serverEpoch: Int
    ) throws {
        let state = keyStore.state
        var newlyUnwrapped: [Int: String] = [:]

        for wrap in wraps where wrap.targetDeviceId == state.identity.deviceId && wrap.vaultId == vaultId {
            let senderSignPub: String
            if wrap.senderDeviceId == state.identity.deviceId {
                senderSignPub = state.identity.signPubB64
            } else {
                guard let sender = state.knownDevices[wrap.senderDeviceId], sender.status == .active else {
                    throw SyncEngineError.untrustedOrRevokedDevice(wrap.senderDeviceId)
                }
                guard Self.verifyDeviceCertChain(deviceId: sender.deviceId, devicesMap: state.knownDevices, vaultId: vaultId) else {
                    throw SyncEngineError.invalidDeviceCert(sender.deviceId)
                }
                senderSignPub = sender.signPub
            }

            let epochKey = try SnapBeamCrypto.unwrapEpochKey(
                wrap,
                recipientKxPrivB64: state.identity.kxPrivB64,
                senderSignPubB64: senderSignPub
            )
            newlyUnwrapped[wrap.epoch] = epochKey.base64EncodedString()
        }

        try keyStore.update { st in
            for (ep, keyB64) in newlyUnwrapped {
                st.epochKeys[ep] = keyB64
            }
            st.currentEpoch = max(st.currentEpoch, serverEpoch)
        }
    }

    private func verifySingleCert(_ cert: DeviceCert, vaultId: String, known: [String: DeviceInfo]) -> Bool {
        guard cert.vaultId == vaultId else { return false }
        if cert.issuerDeviceId == cert.deviceId {
            return SnapBeamCrypto.verifyDeviceCert(cert, issuerSignPubB64: cert.signPub)
        }
        guard let issuer = known[cert.issuerDeviceId] else { return false }
        guard Self.verifyDeviceCertChain(deviceId: issuer.deviceId, devicesMap: known, vaultId: vaultId) else {
            return false
        }
        return SnapBeamCrypto.verifyDeviceCert(cert, issuerSignPubB64: issuer.signPub)
    }

    nonisolated public static func verifyDeviceCertChain(
        deviceId: String,
        devicesMap: [String: DeviceInfo],
        vaultId: String
    ) -> Bool {
        var currentId = deviceId
        var visited: Set<String> = []
        for _ in 0 ..< 16 {
            guard !visited.contains(currentId) else { return false }
            visited.insert(currentId)

            guard let device = devicesMap[currentId],
                  let cert = device.deviceCert else {
                return false
            }
            guard cert.vaultId == vaultId,
                  cert.deviceId == device.deviceId,
                  cert.platform == device.platform,
                  cert.signPub == device.signPub,
                  cert.kxPub == device.kxPub else {
                return false
            }

            if cert.issuerDeviceId == cert.deviceId {
                return SnapBeamCrypto.verifyDeviceCert(cert, issuerSignPubB64: cert.signPub)
            }

            guard let issuer = devicesMap[cert.issuerDeviceId] else {
                return false
            }
            guard SnapBeamCrypto.verifyDeviceCert(cert, issuerSignPubB64: issuer.signPub) else {
                return false
            }
            currentId = issuer.deviceId
        }
        return false
    }

    // MARK: - Helpers

    private func insertOrUpdateItem(_ item: DecryptedItem) {
        if let idx = items.firstIndex(where: { $0.itemId == item.itemId }) {
            items[idx] = item
        } else {
            items.insert(item, at: 0)
            if items.count > 200 {
                items.removeLast(items.count - 200)
            }
        }
    }

    private func syncPublishedFromKeyStore() {
        let state = keyStore.state
        self.vaultId = state.vaultId
        self.deviceStatus = state.deviceStatus
        self.currentEpoch = state.currentEpoch
        self.devices = Array(state.knownDevices.values).sorted {
            ($0.createdAt ?? 0, $0.deviceId) < ($1.createdAt ?? 0, $1.deviceId)
        }
    }

    private func withRevokeCheck<T>(_ op: () async throws -> T) async throws -> T {
        do {
            return try await op()
        } catch let error as SnapBeamAPIError where error.isDeviceRevoked {
            try? keyStore.update { $0.deviceStatus = .revoked }
            syncPublishedFromKeyStore()
            stop()
            lastError = SyncEngineError.deviceRevoked.localizedDescription
            throw SyncEngineError.deviceRevoked
        }
    }

    private func handleError(_ error: Error) {
        if error is CancellationError { return }
        lastError = error.localizedDescription
    }

    private static func inferMimeType(forFilename name: String) -> String {
        let ext = URL(fileURLWithPath: name).pathExtension.lowercased()
        switch ext {
        case "png": return "image/png"
        case "jpg", "jpeg": return "image/jpeg"
        case "tiff", "tif": return "image/tiff"
        case "gif": return "image/gif"
        case "webp": return "image/webp"
        case "heic": return "image/heic"
        case "txt", "md", "log": return "text/plain; charset=utf-8"
        case "json": return "application/json"
        case "pdf": return "application/pdf"
        case "zip": return "application/zip"
        default: return "application/octet-stream"
        }
    }
}
