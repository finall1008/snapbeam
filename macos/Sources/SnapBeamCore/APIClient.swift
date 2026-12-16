import Foundation

public enum SnapBeamAPIError: Error, LocalizedError, Sendable {
    case invalidURL(String)
    case httpError(statusCode: Int, code: String, message: String)
    case decodingError(String)
    case networkError(String)

    public var isDeviceRevoked: Bool {
        if case .httpError(let statusCode, let code, _) = self {
            return statusCode == 403 && code == "device_revoked"
        }
        return false
    }

    public var errorDescription: String? {
        switch self {
        case .invalidURL(let url):
            return "Invalid server URL: \(url)"
        case .httpError(let statusCode, let code, let message):
            return "HTTP \(statusCode) [\(code)]: \(message)"
        case .decodingError(let details):
            return "Response decoding failed: \(details)"
        case .networkError(let details):
            return "Network error: \(details)"
        }
    }
}

public enum ConnectionState: String, Sendable {
    case disconnected
    case connecting
    case connected
}

public final class APIClient: @unchecked Sendable {
    private let lock = NSLock()
    private var _baseURLString: String
    private let session: URLSession
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public init(baseURLString: String, session: URLSession? = nil) {
        self._baseURLString = Self.normalizeBaseURL(baseURLString)
        if let session {
            self.session = session
        } else {
            let config = URLSessionConfiguration.default
            config.timeoutIntervalForRequest = 30
            config.timeoutIntervalForResource = 300
            self.session = URLSession(configuration: config)
        }
        let enc = JSONEncoder()
        enc.outputFormatting = [.withoutEscapingSlashes]
        self.encoder = enc
        self.decoder = JSONDecoder()
    }

    public var baseURLString: String {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _baseURLString
        }
        set {
            lock.lock()
            _baseURLString = Self.normalizeBaseURL(newValue)
            lock.unlock()
        }
    }

    private static func normalizeBaseURL(_ raw: String) -> String {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        return trimmed
    }

    // MARK: - Endpoints

    public func healthz() async throws -> HealthResponse {
        try await sendJSON(method: "GET", path: "/healthz", queryItems: nil, bodyObj: Optional<Int>.none, identity: nil)
    }

    public func bootstrap(request: BootstrapRequest, bootstrapToken: String? = nil) async throws -> BootstrapResponse {
        var extraHeaders: [String: String] = [:]
        if let token = bootstrapToken, !token.isEmpty {
            extraHeaders["X-SnapBeam-Bootstrap-Token"] = token
        }
        return try await sendJSON(
            method: "POST",
            path: "/v1/vaults/bootstrap",
            queryItems: nil,
            bodyObj: request,
            identity: nil,
            extraHeaders: extraHeaders
        )
    }

    public func createPairing(
        vaultId: String,
        ttlSeconds: Int = 300,
        identity: DeviceIdentity
    ) async throws -> CreatePairingResponse {
        try await sendJSON(
            method: "POST",
            path: "/v1/vaults/\(vaultId)/pairings",
            queryItems: nil,
            bodyObj: CreatePairingRequest(ttlSeconds: ttlSeconds),
            identity: identity
        )
    }

    public func registerDevice(request: RegisterDeviceRequest) async throws -> RegisterDeviceResponse {
        try await sendJSON(
            method: "POST",
            path: "/v1/devices/register",
            queryItems: nil,
            bodyObj: request,
            identity: nil
        )
    }

    public func getMyStatus(identity: DeviceIdentity) async throws -> DeviceStatusResponse {
        try await sendJSON(
            method: "GET",
            path: "/v1/devices/me/status",
            queryItems: nil,
            bodyObj: Optional<Int>.none,
            identity: identity
        )
    }

    public func listDevices(identity: DeviceIdentity) async throws -> DeviceListResponse {
        try await sendJSON(
            method: "GET",
            path: "/v1/devices",
            queryItems: nil,
            bodyObj: Optional<Int>.none,
            identity: identity
        )
    }

    public func approveDevice(
        deviceId: String,
        request: ApproveDeviceRequest,
        identity: DeviceIdentity
    ) async throws -> ApproveDeviceResponse {
        try await sendJSON(
            method: "POST",
            path: "/v1/devices/\(deviceId)/approve",
            queryItems: nil,
            bodyObj: request,
            identity: identity
        )
    }

    public func revokeDevice(
        deviceId: String,
        request: RevokeDeviceRequest,
        identity: DeviceIdentity
    ) async throws -> RevokeDeviceResponse {
        try await sendJSON(
            method: "POST",
            path: "/v1/devices/\(deviceId)/revoke",
            queryItems: nil,
            bodyObj: request,
            identity: identity
        )
    }

    public func getKeyWraps(epoch: Int? = nil, identity: DeviceIdentity) async throws -> KeyWrapsResponse {
        let query = epoch.map { [URLQueryItem(name: "epoch", value: String($0))] }
        return try await sendJSON(
            method: "GET",
            path: "/v1/keys/wraps",
            queryItems: query,
            bodyObj: Optional<Int>.none,
            identity: identity
        )
    }

    public func uploadBlob(
        blobId: String,
        ciphertext: Data,
        expiresAt: Int64?,
        identity: DeviceIdentity
    ) async throws -> BlobUploadResponse {
        var extraHeaders: [String: String] = [
            "Content-Type": "application/octet-stream"
        ]
        if let expiresAt {
            extraHeaders["X-SnapBeam-Expires-At"] = String(expiresAt)
        }
        let (data, _) = try await performRawRequest(
            method: "PUT",
            path: "/v1/blobs/\(blobId)",
            queryItems: nil,
            bodyData: ciphertext,
            identity: identity,
            extraHeaders: extraHeaders
        )
        do {
            return try decoder.decode(BlobUploadResponse.self, from: data)
        } catch {
            throw SnapBeamAPIError.decodingError(error.localizedDescription)
        }
    }

    public func downloadBlob(blobId: String, identity: DeviceIdentity) async throws -> Data {
        let (data, _) = try await performRawRequest(
            method: "GET",
            path: "/v1/blobs/\(blobId)",
            queryItems: nil,
            bodyData: nil,
            identity: identity,
            extraHeaders: [:]
        )
        return data
    }

    public func createItem(_ item: SyncItem, identity: DeviceIdentity) async throws -> CreateItemResponse {
        try await sendJSON(
            method: "POST",
            path: "/v1/items",
            queryItems: nil,
            bodyObj: item,
            identity: identity
        )
    }

    public func getEvents(after: Int64, limit: Int = 100, identity: DeviceIdentity) async throws -> EventsResponse {
        let query = [
            URLQueryItem(name: "after", value: String(after)),
            URLQueryItem(name: "limit", value: String(limit))
        ]
        return try await sendJSON(
            method: "GET",
            path: "/v1/events",
            queryItems: query,
            bodyObj: Optional<Int>.none,
            identity: identity
        )
    }

    public func deleteItem(itemId: String, identity: DeviceIdentity) async throws -> DeleteItemResponse {
        try await sendJSON(
            method: "DELETE",
            path: "/v1/items/\(itemId)",
            queryItems: nil,
            bodyObj: Optional<Int>.none,
            identity: identity
        )
    }

    // MARK: - WebSocket Request Builder

    public func makeWebSocketRequest(identity: DeviceIdentity) throws -> URLRequest {
        let currentBase = baseURLString
        guard var components = URLComponents(string: currentBase) else {
            throw SnapBeamAPIError.invalidURL(currentBase)
        }
        switch components.scheme?.lowercased() {
        case "http": components.scheme = "ws"
        case "https": components.scheme = "wss"
        case "ws", "wss": break
        default:
            throw SnapBeamAPIError.invalidURL(currentBase)
        }
        let basePath = components.percentEncodedPath.hasSuffix("/")
            ? String(components.percentEncodedPath.dropLast())
            : components.percentEncodedPath
        components.percentEncodedPath = basePath + "/v1/ws"
        guard let url = components.url else {
            throw SnapBeamAPIError.invalidURL(currentBase)
        }
        let requestURI = components.percentEncodedPath.isEmpty ? "/v1/ws" : components.percentEncodedPath
        let timestampMs = Int64(Date().timeIntervalSince1970 * 1000)
        let nonce = UUID().uuidString.lowercased()
        let sig = try SnapBeamCrypto.signAuthRequest(
            identity: identity,
            method: "GET",
            pathWithQuery: requestURI,
            body: Data(),
            timestampMs: timestampMs,
            nonce: nonce
        )
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue(identity.deviceId, forHTTPHeaderField: "X-SnapBeam-Device")
        req.setValue(String(timestampMs), forHTTPHeaderField: "X-SnapBeam-Timestamp")
        req.setValue(nonce, forHTTPHeaderField: "X-SnapBeam-Nonce")
        req.setValue(sig, forHTTPHeaderField: "X-SnapBeam-Signature")
        return req
    }

    // MARK: - Internal Request Plumbing

    private func sendJSON<Req: Encodable, Resp: Decodable>(
        method: String,
        path: String,
        queryItems: [URLQueryItem]?,
        bodyObj: Req?,
        identity: DeviceIdentity?,
        extraHeaders: [String: String] = [:]
    ) async throws -> Resp {
        var bodyData: Data?
        var headers = extraHeaders
        if let bodyObj {
            bodyData = try encoder.encode(bodyObj)
            headers["Content-Type"] = "application/json"
        }
        let (data, _) = try await performRawRequest(
            method: method,
            path: path,
            queryItems: queryItems,
            bodyData: bodyData,
            identity: identity,
            extraHeaders: headers
        )
        do {
            return try decoder.decode(Resp.self, from: data)
        } catch {
            let preview = String(data: data.prefix(256), encoding: .utf8) ?? "<binary>"
            throw SnapBeamAPIError.decodingError("\(error.localizedDescription) (body: \(preview))")
        }
    }

    private func buildURLAndRequestURI(path: String, queryItems: [URLQueryItem]?) throws -> (URL, String) {
        let currentBase = baseURLString
        guard var components = URLComponents(string: currentBase) else {
            throw SnapBeamAPIError.invalidURL(currentBase)
        }
        let basePath = components.percentEncodedPath.hasSuffix("/")
            ? String(components.percentEncodedPath.dropLast())
            : components.percentEncodedPath
        let normalizedPath = path.hasPrefix("/") ? path : "/\(path)"
        components.percentEncodedPath = basePath + normalizedPath
        if let queryItems, !queryItems.isEmpty {
            components.queryItems = queryItems
        }
        guard let url = components.url else {
            throw SnapBeamAPIError.invalidURL(currentBase + normalizedPath)
        }
        let pathPart = components.percentEncodedPath.isEmpty ? "/" : components.percentEncodedPath
        let queryPart = components.percentEncodedQuery.map { "?\($0)" } ?? ""
        return (url, pathPart + queryPart)
    }

    private func performRawRequest(
        method: String,
        path: String,
        queryItems: [URLQueryItem]?,
        bodyData: Data?,
        identity: DeviceIdentity?,
        extraHeaders: [String: String]
    ) async throws -> (Data, HTTPURLResponse) {
        let (url, requestURI) = try buildURLAndRequestURI(path: path, queryItems: queryItems)
        var request = URLRequest(url: url)
        request.httpMethod = method.uppercased()
        request.httpBody = bodyData
        for (k, v) in extraHeaders {
            request.setValue(v, forHTTPHeaderField: k)
        }

        if let identity {
            let timestampMs = Int64(Date().timeIntervalSince1970 * 1000)
            let nonce = UUID().uuidString.lowercased()
            let signature = try SnapBeamCrypto.signAuthRequest(
                identity: identity,
                method: method,
                pathWithQuery: requestURI,
                body: bodyData ?? Data(),
                timestampMs: timestampMs,
                nonce: nonce
            )
            request.setValue(identity.deviceId, forHTTPHeaderField: "X-SnapBeam-Device")
            request.setValue(String(timestampMs), forHTTPHeaderField: "X-SnapBeam-Timestamp")
            request.setValue(nonce, forHTTPHeaderField: "X-SnapBeam-Nonce")
            request.setValue(signature, forHTTPHeaderField: "X-SnapBeam-Signature")
        }

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            throw SnapBeamAPIError.networkError(error.localizedDescription)
        }

        guard let httpResponse = response as? HTTPURLResponse else {
            throw SnapBeamAPIError.networkError("Non-HTTP response")
        }

        guard (200 ..< 300).contains(httpResponse.statusCode) else {
            if let envelope = try? decoder.decode(APIErrorEnvelope.self, from: data) {
                throw SnapBeamAPIError.httpError(
                    statusCode: httpResponse.statusCode,
                    code: envelope.error.code,
                    message: envelope.error.message
                )
            }
            let rawText = String(data: data, encoding: .utf8) ?? ""
            throw SnapBeamAPIError.httpError(
                statusCode: httpResponse.statusCode,
                code: "http_\(httpResponse.statusCode)",
                message: rawText
            )
        }

        return (data, httpResponse)
    }
}

// MARK: - WebSocket Client (Reconnect + Exponential Backoff + Heartbeat)

public final class WebSocketClient: NSObject, URLSessionWebSocketDelegate, @unchecked Sendable {
    private let apiClient: APIClient
    private let lock = NSLock()
    private var isRunning = false
    private var loopTask: Task<Void, Never>?
    private var currentTask: URLSessionWebSocketTask?
    private var session: URLSession?
    private var onOpenHandler: (@Sendable () -> Void)?
    private var onCloseHandler: (@Sendable () -> Void)?

    public init(apiClient: APIClient) {
        self.apiClient = apiClient
        super.init()
    }

    public func start(
        identityProvider: @escaping @Sendable () -> DeviceIdentity,
        onStateChange: @escaping @Sendable (ConnectionState) -> Void,
        onEvent: @escaping @Sendable (SyncEvent) -> Void,
        onReconnectSync: @escaping @Sendable () -> Void
    ) {
        stop()

        lock.lock()
        isRunning = true
        let config = URLSessionConfiguration.default
        config.timeoutIntervalForRequest = 30
        let wsSession = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        self.session = wsSession
        lock.unlock()

        loopTask = Task { [weak self] in
            guard let self else { return }
            let backoffSteps: [Double] = [1, 2, 4, 8, 16, 30]
            var attempt = 0

            while self.shouldContinue() && !Task.isCancelled {
                onStateChange(.connecting)
                let identity = identityProvider()
                let request: URLRequest
                do {
                    request = try self.apiClient.makeWebSocketRequest(identity: identity)
                } catch {
                    onStateChange(.disconnected)
                    let delay = backoffSteps[min(attempt, backoffSteps.count - 1)]
                    attempt += 1
                    try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
                    continue
                }

                let task = wsSession.webSocketTask(with: request)
                self.setCurrentTask(task)

                let openedStream = AsyncStream<Bool> { continuation in
                    self.setLifecycleHandlers(
                        onOpen: {
                            continuation.yield(true)
                            continuation.finish()
                        },
                        onClose: {
                            continuation.yield(false)
                            continuation.finish()
                        }
                    )
                }

                task.resume()

                var didOpen = false
                for await opened in openedStream {
                    didOpen = opened
                    break
                }

                if !didOpen || !self.shouldContinue() || Task.isCancelled {
                    task.cancel(with: .goingAway, reason: nil)
                    self.clearCurrentTask(task)
                    onStateChange(.disconnected)
                    if !self.shouldContinue() || Task.isCancelled { break }
                    let delay = backoffSteps[min(attempt, backoffSteps.count - 1)]
                    attempt += 1
                    try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
                    continue
                }

                attempt = 0
                onStateChange(.connected)
                onReconnectSync()

                let heartbeatTask = Task {
                    while !Task.isCancelled && self.shouldContinue() {
                        try? await Task.sleep(nanoseconds: 25_000_000_000)
                        if Task.isCancelled || !self.shouldContinue() { break }
                        let pingOk = await withCheckedContinuation { (cont: CheckedContinuation<Bool, Never>) in
                            task.sendPing { error in
                                cont.resume(returning: error == nil)
                            }
                        }
                        if !pingOk {
                            task.cancel(with: .abnormalClosure, reason: nil)
                            break
                        }
                    }
                }

                let decoder = JSONDecoder()
                while self.shouldContinue() && !Task.isCancelled {
                    do {
                        let message = try await task.receive()
                        switch message {
                        case .string(let text):
                            if let data = text.data(using: .utf8),
                               let event = try? decoder.decode(SyncEvent.self, from: data) {
                                onEvent(event)
                            }
                        case .data(let data):
                            if let event = try? decoder.decode(SyncEvent.self, from: data) {
                                onEvent(event)
                            }
                        @unknown default:
                            break
                        }
                    } catch {
                        break
                    }
                }

                heartbeatTask.cancel()
                task.cancel(with: .normalClosure, reason: nil)
                self.clearCurrentTask(task)
                onStateChange(.disconnected)

                if !self.shouldContinue() || Task.isCancelled {
                    break
                }

                let delay = backoffSteps[min(attempt, backoffSteps.count - 1)]
                attempt += 1
                try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            }
        }
    }

    public func stop() {
        lock.lock()
        isRunning = false
        let taskToCancel = currentTask
        currentTask = nil
        let loop = loopTask
        loopTask = nil
        let sess = session
        session = nil
        let closeHandler = onCloseHandler
        onOpenHandler = nil
        onCloseHandler = nil
        lock.unlock()

        closeHandler?()
        loop?.cancel()
        taskToCancel?.cancel(with: .goingAway, reason: nil)
        sess?.invalidateAndCancel()
    }

    private func shouldContinue() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return isRunning
    }

    private func setCurrentTask(_ task: URLSessionWebSocketTask) {
        lock.lock()
        currentTask = task
        lock.unlock()
    }

    private func clearCurrentTask(_ task: URLSessionWebSocketTask) {
        lock.lock()
        if currentTask === task {
            currentTask = nil
        }
        lock.unlock()
    }

    private func setLifecycleHandlers(
        onOpen: @escaping @Sendable () -> Void,
        onClose: @escaping @Sendable () -> Void
    ) {
        lock.lock()
        self.onOpenHandler = onOpen
        self.onCloseHandler = onClose
        lock.unlock()
    }

    public func urlSession(
        _ session: URLSession,
        webSocketTask: URLSessionWebSocketTask,
        didOpenWithProtocol protocol: String?
    ) {
        lock.lock()
        let handler = onOpenHandler
        onOpenHandler = nil
        onCloseHandler = nil
        lock.unlock()
        handler?()
    }

    public func urlSession(
        _ session: URLSession,
        webSocketTask: URLSessionWebSocketTask,
        didCloseWith closeCode: URLSessionWebSocketTask.CloseCode,
        reason: Data?
    ) {
        lock.lock()
        let handler = onCloseHandler
        onOpenHandler = nil
        onCloseHandler = nil
        lock.unlock()
        handler?()
    }

    public func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didCompleteWithError error: Error?
    ) {
        if error != nil {
            lock.lock()
            let handler = onCloseHandler
            onOpenHandler = nil
            onCloseHandler = nil
            lock.unlock()
            handler?()
        }
    }
}
