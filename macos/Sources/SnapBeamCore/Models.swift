import Foundation

// MARK: - Protocol Enums

public enum DevicePlatform: String, Codable, CaseIterable, Sendable {
    case macos
    case android
    case linux
    case windows
    case cli
}

public enum DeviceStatus: String, Codable, CaseIterable, Sendable {
    case pending
    case active
    case revoked
}

public enum ItemKind: String, Codable, CaseIterable, Sendable {
    case text
    case image
    case file
}

public enum ItemRoute: String, Codable, CaseIterable, Sendable {
    case clipboard
    case inbox
    case agent
}

public enum SyncEventType: Codable, Hashable, Sendable {
    case itemCreated
    case itemDeleted
    case devicePending
    case deviceApproved
    case deviceRevoked
    case epochRotated
    case unknown(String)

    public var rawValue: String {
        switch self {
        case .itemCreated: return "item_created"
        case .itemDeleted: return "item_deleted"
        case .devicePending: return "device_pending"
        case .deviceApproved: return "device_approved"
        case .deviceRevoked: return "device_revoked"
        case .epochRotated: return "epoch_rotated"
        case .unknown(let value): return value
        }
    }

    public init(rawValue: String) {
        switch rawValue {
        case "item_created": self = .itemCreated
        case "item_deleted": self = .itemDeleted
        case "device_pending": self = .devicePending
        case "device_approved": self = .deviceApproved
        case "device_revoked": self = .deviceRevoked
        case "epoch_rotated": self = .epochRotated
        default: self = .unknown(rawValue)
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        self.init(rawValue: raw)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

// MARK: - Identity & Local State

public struct DeviceIdentity: Codable, Equatable, Sendable {
    public var deviceId: String
    public var name: String
    public var platform: String
    public var signPrivB64: String
    public var signPubB64: String
    public var kxPrivB64: String
    public var kxPubB64: String

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case name
        case platform
        case signPrivB64 = "sign_priv_b64"
        case signPubB64 = "sign_pub_b64"
        case kxPrivB64 = "kx_priv_b64"
        case kxPubB64 = "kx_pub_b64"
    }

    public init(
        deviceId: String,
        name: String,
        platform: String = DevicePlatform.macos.rawValue,
        signPrivB64: String,
        signPubB64: String,
        kxPrivB64: String,
        kxPubB64: String
    ) {
        self.deviceId = deviceId
        self.name = name
        self.platform = platform
        self.signPrivB64 = signPrivB64
        self.signPubB64 = signPubB64
        self.kxPrivB64 = kxPrivB64
        self.kxPubB64 = kxPubB64
    }
}

public struct AppConfig: Codable, Equatable, Sendable {
    public var serverURL: String
    public var autoSyncClipboard: Bool
    public var defaultTTLHours: Int

    enum CodingKeys: String, CodingKey {
        case serverURL = "server_url"
        case autoSyncClipboard = "auto_sync_clipboard"
        case defaultTTLHours = "default_ttl_hours"
    }

    public init(
        serverURL: String = "http://127.0.0.1:8080",
        autoSyncClipboard: Bool = true,
        defaultTTLHours: Int = 24
    ) {
        self.serverURL = serverURL
        self.autoSyncClipboard = autoSyncClipboard
        self.defaultTTLHours = defaultTTLHours
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.serverURL = try c.decodeIfPresent(String.self, forKey: .serverURL) ?? "http://127.0.0.1:8080"
        self.autoSyncClipboard = try c.decodeIfPresent(Bool.self, forKey: .autoSyncClipboard) ?? true
        self.defaultTTLHours = try c.decodeIfPresent(Int.self, forKey: .defaultTTLHours) ?? 24
    }
}

public struct VaultState: Codable, Equatable, Sendable {
    public var identity: DeviceIdentity
    public var vaultId: String?
    public var deviceStatus: DeviceStatus?
    public var currentEpoch: Int
    public var epochKeys: [Int: String]
    public var knownDevices: [String: DeviceInfo]
    public var lastSeq: Int64
    public var config: AppConfig
    public var localDeviceCert: DeviceCert?
    public var pendingPairCode: String?

    enum CodingKeys: String, CodingKey {
        case identity
        case vaultId = "vault_id"
        case deviceStatus = "device_status"
        case currentEpoch = "current_epoch"
        case epochKeys = "epoch_keys"
        case knownDevices = "known_devices"
        case lastSeq = "last_seq"
        case config
        case localDeviceCert = "local_device_cert"
        case pendingPairCode = "pending_pair_code"
    }

    public init(
        identity: DeviceIdentity,
        vaultId: String? = nil,
        deviceStatus: DeviceStatus? = nil,
        currentEpoch: Int = 0,
        epochKeys: [Int: String] = [:],
        knownDevices: [String: DeviceInfo] = [:],
        lastSeq: Int64 = 0,
        config: AppConfig = AppConfig(),
        localDeviceCert: DeviceCert? = nil,
        pendingPairCode: String? = nil
    ) {
        self.identity = identity
        self.vaultId = vaultId
        self.deviceStatus = deviceStatus
        self.currentEpoch = currentEpoch
        self.epochKeys = epochKeys
        self.knownDevices = knownDevices
        self.lastSeq = lastSeq
        self.config = config
        self.localDeviceCert = localDeviceCert
        self.pendingPairCode = pendingPairCode
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.identity = try c.decode(DeviceIdentity.self, forKey: .identity)
        self.vaultId = try c.decodeIfPresent(String.self, forKey: .vaultId)
        self.deviceStatus = try c.decodeIfPresent(DeviceStatus.self, forKey: .deviceStatus)
        self.currentEpoch = try c.decodeIfPresent(Int.self, forKey: .currentEpoch) ?? 0
        let rawEpochMap = try c.decodeIfPresent([String: String].self, forKey: .epochKeys) ?? [:]
        var parsedEpochs: [Int: String] = [:]
        for (k, v) in rawEpochMap {
            if let epoch = Int(k) {
                parsedEpochs[epoch] = v
            }
        }
        self.epochKeys = parsedEpochs
        self.knownDevices = try c.decodeIfPresent([String: DeviceInfo].self, forKey: .knownDevices) ?? [:]
        self.lastSeq = try c.decodeIfPresent(Int64.self, forKey: .lastSeq) ?? 0
        self.config = try c.decodeIfPresent(AppConfig.self, forKey: .config) ?? AppConfig()
        self.localDeviceCert = try c.decodeIfPresent(DeviceCert.self, forKey: .localDeviceCert)
        self.pendingPairCode = try c.decodeIfPresent(String.self, forKey: .pendingPairCode)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(identity, forKey: .identity)
        try c.encodeIfPresent(vaultId, forKey: .vaultId)
        try c.encodeIfPresent(deviceStatus, forKey: .deviceStatus)
        try c.encode(currentEpoch, forKey: .currentEpoch)
        let stringEpochMap = Dictionary(uniqueKeysWithValues: epochKeys.map { (String($0.key), $0.value) })
        try c.encode(stringEpochMap, forKey: .epochKeys)
        try c.encode(knownDevices, forKey: .knownDevices)
        try c.encode(lastSeq, forKey: .lastSeq)
        try c.encode(config, forKey: .config)
        try c.encodeIfPresent(localDeviceCert, forKey: .localDeviceCert)
        try c.encodeIfPresent(pendingPairCode, forKey: .pendingPairCode)
    }
}

// MARK: - Protocol Core Models

public struct BootstrapDevice: Codable, Equatable, Sendable {
    public var deviceId: String
    public var name: String
    public var platform: String
    public var signPub: String
    public var kxPub: String

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case name
        case platform
        case signPub = "sign_pub"
        case kxPub = "kx_pub"
    }

    public init(deviceId: String, name: String, platform: String, signPub: String, kxPub: String) {
        self.deviceId = deviceId
        self.name = name
        self.platform = platform
        self.signPub = signPub
        self.kxPub = kxPub
    }
}

public struct DeviceCert: Codable, Equatable, Sendable {
    public var vaultId: String
    public var deviceId: String
    public var platform: String
    public var signPub: String
    public var kxPub: String
    public var issuerDeviceId: String
    public var issuedAt: Int64
    public var signature: String

    enum CodingKeys: String, CodingKey {
        case vaultId = "vault_id"
        case deviceId = "device_id"
        case platform
        case signPub = "sign_pub"
        case kxPub = "kx_pub"
        case issuerDeviceId = "issuer_device_id"
        case issuedAt = "issued_at"
        case signature
    }

    public init(
        vaultId: String,
        deviceId: String,
        platform: String,
        signPub: String,
        kxPub: String,
        issuerDeviceId: String,
        issuedAt: Int64,
        signature: String
    ) {
        self.vaultId = vaultId
        self.deviceId = deviceId
        self.platform = platform
        self.signPub = signPub
        self.kxPub = kxPub
        self.issuerDeviceId = issuerDeviceId
        self.issuedAt = issuedAt
        self.signature = signature
    }
}

public struct DeviceInfo: Codable, Equatable, Identifiable, Sendable {
    public var id: String { deviceId }
    public var deviceId: String
    public var name: String
    public var platform: String
    public var status: DeviceStatus
    public var signPub: String
    public var kxPub: String
    public var sasCode: String?
    public var createdAt: Int64?
    public var deviceCert: DeviceCert?

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case name
        case platform
        case status
        case signPub = "sign_pub"
        case kxPub = "kx_pub"
        case sasCode = "sas_code"
        case createdAt = "created_at"
        case deviceCert = "device_cert"
    }

    public init(
        deviceId: String,
        name: String,
        platform: String,
        status: DeviceStatus = .pending,
        signPub: String,
        kxPub: String,
        sasCode: String? = nil,
        createdAt: Int64? = nil,
        deviceCert: DeviceCert? = nil
    ) {
        self.deviceId = deviceId
        self.name = name
        self.platform = platform
        self.status = status
        self.signPub = signPub
        self.kxPub = kxPub
        self.sasCode = sasCode
        self.createdAt = createdAt
        self.deviceCert = deviceCert
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.deviceId = try c.decode(String.self, forKey: .deviceId)
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        self.platform = try c.decodeIfPresent(String.self, forKey: .platform) ?? ""
        self.status = try c.decodeIfPresent(DeviceStatus.self, forKey: .status) ?? .pending
        self.signPub = try c.decode(String.self, forKey: .signPub)
        self.kxPub = try c.decode(String.self, forKey: .kxPub)
        self.sasCode = try c.decodeIfPresent(String.self, forKey: .sasCode)
        self.createdAt = try c.decodeIfPresent(Int64.self, forKey: .createdAt)
        self.deviceCert = try c.decodeIfPresent(DeviceCert.self, forKey: .deviceCert)
    }
}

public struct KeyWrap: Codable, Equatable, Sendable {
    public var vaultId: String
    public var epoch: Int
    public var senderDeviceId: String
    public var targetDeviceId: String
    public var ephPub: String
    public var nonce: String
    public var ciphertext: String
    public var signature: String

    enum CodingKeys: String, CodingKey {
        case vaultId = "vault_id"
        case epoch
        case senderDeviceId = "sender_device_id"
        case targetDeviceId = "target_device_id"
        case ephPub = "eph_pub"
        case nonce
        case ciphertext
        case signature
    }

    public init(
        vaultId: String,
        epoch: Int,
        senderDeviceId: String,
        targetDeviceId: String,
        ephPub: String,
        nonce: String,
        ciphertext: String,
        signature: String
    ) {
        self.vaultId = vaultId
        self.epoch = epoch
        self.senderDeviceId = senderDeviceId
        self.targetDeviceId = targetDeviceId
        self.ephPub = ephPub
        self.nonce = nonce
        self.ciphertext = ciphertext
        self.signature = signature
    }
}

public struct RevokeStatement: Codable, Equatable, Sendable {
    public var vaultId: String
    public var targetDeviceId: String
    public var newEpoch: Int
    public var issuerDeviceId: String
    public var issuedAt: Int64
    public var signature: String

    enum CodingKeys: String, CodingKey {
        case vaultId = "vault_id"
        case targetDeviceId = "target_device_id"
        case newEpoch = "new_epoch"
        case issuerDeviceId = "issuer_device_id"
        case issuedAt = "issued_at"
        case signature
    }

    public init(
        vaultId: String,
        targetDeviceId: String,
        newEpoch: Int,
        issuerDeviceId: String,
        issuedAt: Int64,
        signature: String
    ) {
        self.vaultId = vaultId
        self.targetDeviceId = targetDeviceId
        self.newEpoch = newEpoch
        self.issuerDeviceId = issuerDeviceId
        self.issuedAt = issuedAt
        self.signature = signature
    }
}

public struct ItemMeta: Codable, Equatable, Sendable {
    public var mime: String
    public var filename: String
    public var originApp: String
    public var contentSha256: String
    public var route: ItemRoute
    public var burnAfterRead: Bool

    enum CodingKeys: String, CodingKey {
        case mime
        case filename
        case originApp = "origin_app"
        case contentSha256 = "content_sha256"
        case route
        case burnAfterRead = "burn_after_read"
    }

    public init(
        mime: String,
        filename: String = "",
        originApp: String = "",
        contentSha256: String,
        route: ItemRoute = .clipboard,
        burnAfterRead: Bool = false
    ) {
        self.mime = mime
        self.filename = filename
        self.originApp = originApp
        self.contentSha256 = contentSha256
        self.route = route
        self.burnAfterRead = burnAfterRead
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.mime = try c.decodeIfPresent(String.self, forKey: .mime) ?? "application/octet-stream"
        self.filename = try c.decodeIfPresent(String.self, forKey: .filename) ?? ""
        self.originApp = try c.decodeIfPresent(String.self, forKey: .originApp) ?? ""
        self.contentSha256 = try c.decode(String.self, forKey: .contentSha256)
        self.route = try c.decodeIfPresent(ItemRoute.self, forKey: .route) ?? .clipboard
        self.burnAfterRead = try c.decodeIfPresent(Bool.self, forKey: .burnAfterRead) ?? false
    }
}

public struct SyncItem: Codable, Equatable, Sendable {
    public var itemId: String
    public var vaultId: String
    public var senderDeviceId: String
    public var epoch: Int
    public var kind: ItemKind
    public var blobId: String
    public var blobSize: Int
    public var inlinePayload: String
    public var nonce: String
    public var ciphertextSha256: String
    public var expiresAt: Int64
    public var burnAfterRead: Bool
    public var signature: String

    enum CodingKeys: String, CodingKey {
        case itemId = "item_id"
        case vaultId = "vault_id"
        case senderDeviceId = "sender_device_id"
        case epoch
        case kind
        case blobId = "blob_id"
        case blobSize = "blob_size"
        case inlinePayload = "inline_payload"
        case nonce
        case ciphertextSha256 = "ciphertext_sha256"
        case expiresAt = "expires_at"
        case burnAfterRead = "burn_after_read"
        case signature
    }

    public init(
        itemId: String,
        vaultId: String,
        senderDeviceId: String,
        epoch: Int,
        kind: ItemKind,
        blobId: String = "",
        blobSize: Int = 0,
        inlinePayload: String = "",
        nonce: String,
        ciphertextSha256: String,
        expiresAt: Int64,
        burnAfterRead: Bool = false,
        signature: String
    ) {
        self.itemId = itemId
        self.vaultId = vaultId
        self.senderDeviceId = senderDeviceId
        self.epoch = epoch
        self.kind = kind
        self.blobId = blobId
        self.blobSize = blobSize
        self.inlinePayload = inlinePayload
        self.nonce = nonce
        self.ciphertextSha256 = ciphertextSha256
        self.expiresAt = expiresAt
        self.burnAfterRead = burnAfterRead
        self.signature = signature
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.itemId = try c.decode(String.self, forKey: .itemId)
        self.vaultId = try c.decode(String.self, forKey: .vaultId)
        self.senderDeviceId = try c.decode(String.self, forKey: .senderDeviceId)
        self.epoch = try c.decode(Int.self, forKey: .epoch)
        self.kind = try c.decode(ItemKind.self, forKey: .kind)
        self.blobId = try c.decodeIfPresent(String.self, forKey: .blobId) ?? ""
        self.blobSize = try c.decodeIfPresent(Int.self, forKey: .blobSize) ?? 0
        self.inlinePayload = try c.decodeIfPresent(String.self, forKey: .inlinePayload) ?? ""
        self.nonce = try c.decode(String.self, forKey: .nonce)
        self.ciphertextSha256 = try c.decode(String.self, forKey: .ciphertextSha256)
        self.expiresAt = try c.decodeIfPresent(Int64.self, forKey: .expiresAt) ?? 0
        self.burnAfterRead = try c.decodeIfPresent(Bool.self, forKey: .burnAfterRead) ?? false
        self.signature = try c.decode(String.self, forKey: .signature)
    }
}

public enum JSONValue: Codable, Equatable, Sendable {
    case string(String)
    case int(Int64)
    case double(Double)
    case bool(Bool)
    case object([String: JSONValue])
    case array([JSONValue])
    case null

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let boolVal = try? container.decode(Bool.self) {
            self = .bool(boolVal)
        } else if let intVal = try? container.decode(Int64.self) {
            self = .int(intVal)
        } else if let doubleVal = try? container.decode(Double.self) {
            self = .double(doubleVal)
        } else if let stringVal = try? container.decode(String.self) {
            self = .string(stringVal)
        } else if let arrayVal = try? container.decode([JSONValue].self) {
            self = .array(arrayVal)
        } else if let objectVal = try? container.decode([String: JSONValue].self) {
            self = .object(objectVal)
        } else {
            throw DecodingError.typeMismatch(
                JSONValue.self,
                DecodingError.Context(codingPath: decoder.codingPath, debugDescription: "Unsupported JSON value")
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .string(let v): try container.encode(v)
        case .int(let v): try container.encode(v)
        case .double(let v): try container.encode(v)
        case .bool(let v): try container.encode(v)
        case .object(let v): try container.encode(v)
        case .array(let v): try container.encode(v)
        case .null: try container.encodeNil()
        }
    }

    public subscript(key: String) -> JSONValue? {
        if case .object(let dict) = self {
            return dict[key]
        }
        return nil
    }

    public var stringValue: String? {
        if case .string(let v) = self { return v }
        return nil
    }

    public var intValue: Int64? {
        if case .int(let v) = self { return v }
        if case .double(let d) = self { return Int64(d) }
        return nil
    }

    public func decodeAs<T: Decodable>(_ type: T.Type) throws -> T {
        let data = try JSONEncoder().encode(self)
        return try JSONDecoder().decode(T.self, from: data)
    }
}

public struct SyncEvent: Codable, Equatable, Sendable {
    public var seq: Int64
    public var type: SyncEventType
    public var vaultId: String
    public var createdAt: Int64
    public var payload: JSONValue?

    enum CodingKeys: String, CodingKey {
        case seq
        case type
        case vaultId = "vault_id"
        case createdAt = "created_at"
        case payload
    }

    public init(seq: Int64, type: SyncEventType, vaultId: String, createdAt: Int64, payload: JSONValue? = nil) {
        self.seq = seq
        self.type = type
        self.vaultId = vaultId
        self.createdAt = createdAt
        self.payload = payload
    }

    public func decodePayload<T: Decodable>(_ type: T.Type) throws -> T {
        guard let payload else {
            throw DecodingError.valueNotFound(T.self, DecodingError.Context(codingPath: [], debugDescription: "Missing event payload"))
        }
        return try payload.decodeAs(T.self)
    }
}

public struct ItemDeletedPayload: Codable, Equatable, Sendable {
    public var itemId: String

    enum CodingKeys: String, CodingKey {
        case itemId = "item_id"
    }
}

public struct DecryptedItem: Identifiable, Equatable, Sendable {
    public var id: String { itemId }
    public var itemId: String
    public var vaultId: String
    public var senderDeviceId: String
    public var senderName: String
    public var epoch: Int
    public var seq: Int64
    public var kind: ItemKind
    public var meta: ItemMeta
    public var rawContent: Data
    public var localFilePath: String?
    public var createdAt: Int64
    public var expiresAt: Int64
    public var burnAfterRead: Bool
    public var isOutgoing: Bool

    public var textContent: String? {
        guard kind == .text else { return nil }
        return String(data: rawContent, encoding: .utf8)
    }

    public init(
        itemId: String,
        vaultId: String,
        senderDeviceId: String,
        senderName: String,
        epoch: Int,
        seq: Int64,
        kind: ItemKind,
        meta: ItemMeta,
        rawContent: Data,
        localFilePath: String? = nil,
        createdAt: Int64,
        expiresAt: Int64,
        burnAfterRead: Bool,
        isOutgoing: Bool
    ) {
        self.itemId = itemId
        self.vaultId = vaultId
        self.senderDeviceId = senderDeviceId
        self.senderName = senderName
        self.epoch = epoch
        self.seq = seq
        self.kind = kind
        self.meta = meta
        self.rawContent = rawContent
        self.localFilePath = localFilePath
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.burnAfterRead = burnAfterRead
        self.isOutgoing = isOutgoing
    }
}

// MARK: - HTTP API Request / Response DTOs

public struct APIErrorDetail: Codable, Equatable, Sendable {
    public var code: String
    public var message: String
}

public struct APIErrorEnvelope: Codable, Equatable, Sendable {
    public var error: APIErrorDetail
}

public struct HealthResponse: Codable, Equatable, Sendable {
    public var status: String
    public var version: String
}

public struct BootstrapRequest: Codable, Equatable, Sendable {
    public var vaultId: String
    public var device: BootstrapDevice
    public var deviceCert: DeviceCert
    public var keyWrap: KeyWrap

    enum CodingKeys: String, CodingKey {
        case vaultId = "vault_id"
        case device
        case deviceCert = "device_cert"
        case keyWrap = "key_wrap"
    }

    public init(vaultId: String, device: BootstrapDevice, deviceCert: DeviceCert, keyWrap: KeyWrap) {
        self.vaultId = vaultId
        self.device = device
        self.deviceCert = deviceCert
        self.keyWrap = keyWrap
    }
}

public struct BootstrapResponse: Codable, Equatable, Sendable {
    public var vaultId: String
    public var deviceId: String
    public var currentEpoch: Int

    enum CodingKeys: String, CodingKey {
        case vaultId = "vault_id"
        case deviceId = "device_id"
        case currentEpoch = "current_epoch"
    }
}

public struct CreatePairingRequest: Codable, Equatable, Sendable {
    public var ttlSeconds: Int

    enum CodingKeys: String, CodingKey {
        case ttlSeconds = "ttl_seconds"
    }

    public init(ttlSeconds: Int = 300) {
        self.ttlSeconds = ttlSeconds
    }
}

public struct CreatePairingResponse: Codable, Equatable, Sendable {
    public var pairCode: String
    public var vaultId: String
    public var expiresAt: Int64

    enum CodingKeys: String, CodingKey {
        case pairCode = "pair_code"
        case vaultId = "vault_id"
        case expiresAt = "expires_at"
    }
}

public struct RegisterDeviceRequest: Codable, Equatable, Sendable {
    public var pairCode: String
    public var deviceId: String
    public var name: String
    public var platform: String
    public var signPub: String
    public var kxPub: String
    public var issuedAt: Int64
    public var signature: String

    enum CodingKeys: String, CodingKey {
        case pairCode = "pair_code"
        case deviceId = "device_id"
        case name
        case platform
        case signPub = "sign_pub"
        case kxPub = "kx_pub"
        case issuedAt = "issued_at"
        case signature
    }

    public init(
        pairCode: String,
        deviceId: String,
        name: String,
        platform: String,
        signPub: String,
        kxPub: String,
        issuedAt: Int64,
        signature: String
    ) {
        self.pairCode = pairCode
        self.deviceId = deviceId
        self.name = name
        self.platform = platform
        self.signPub = signPub
        self.kxPub = kxPub
        self.issuedAt = issuedAt
        self.signature = signature
    }
}

public struct RegisterDeviceResponse: Codable, Equatable, Sendable {
    public var vaultId: String
    public var deviceId: String
    public var status: DeviceStatus
    public var sasCode: String

    enum CodingKeys: String, CodingKey {
        case vaultId = "vault_id"
        case deviceId = "device_id"
        case status
        case sasCode = "sas_code"
    }
}

public struct DeviceStatusResponse: Codable, Equatable, Sendable {
    public var vaultId: String
    public var deviceId: String
    public var status: DeviceStatus
    public var currentEpoch: Int
    public var deviceCert: DeviceCert?
    public var keyWraps: [KeyWrap]

    enum CodingKeys: String, CodingKey {
        case vaultId = "vault_id"
        case deviceId = "device_id"
        case status
        case currentEpoch = "current_epoch"
        case deviceCert = "device_cert"
        case keyWraps = "key_wraps"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.vaultId = try c.decode(String.self, forKey: .vaultId)
        self.deviceId = try c.decode(String.self, forKey: .deviceId)
        self.status = try c.decode(DeviceStatus.self, forKey: .status)
        self.currentEpoch = try c.decodeIfPresent(Int.self, forKey: .currentEpoch) ?? 0
        self.deviceCert = try c.decodeIfPresent(DeviceCert.self, forKey: .deviceCert)
        self.keyWraps = try c.decodeIfPresent([KeyWrap].self, forKey: .keyWraps) ?? []
    }
}

public struct DeviceListResponse: Codable, Equatable, Sendable {
    public var vaultId: String
    public var currentEpoch: Int
    public var devices: [DeviceInfo]

    enum CodingKeys: String, CodingKey {
        case vaultId = "vault_id"
        case currentEpoch = "current_epoch"
        case devices
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.vaultId = try c.decode(String.self, forKey: .vaultId)
        self.currentEpoch = try c.decodeIfPresent(Int.self, forKey: .currentEpoch) ?? 0
        self.devices = try c.decodeIfPresent([DeviceInfo].self, forKey: .devices) ?? []
    }
}

public struct ApproveDeviceRequest: Codable, Equatable, Sendable {
    public var deviceCert: DeviceCert
    public var keyWrap: KeyWrap

    enum CodingKeys: String, CodingKey {
        case deviceCert = "device_cert"
        case keyWrap = "key_wrap"
    }

    public init(deviceCert: DeviceCert, keyWrap: KeyWrap) {
        self.deviceCert = deviceCert
        self.keyWrap = keyWrap
    }
}

public struct ApproveDeviceResponse: Codable, Equatable, Sendable {
    public var deviceId: String
    public var status: DeviceStatus
    public var currentEpoch: Int

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case status
        case currentEpoch = "current_epoch"
    }
}

public struct RevokeDeviceRequest: Codable, Equatable, Sendable {
    public var revoke: RevokeStatement
    public var keyWraps: [KeyWrap]

    enum CodingKeys: String, CodingKey {
        case revoke
        case keyWraps = "key_wraps"
    }

    public init(revoke: RevokeStatement, keyWraps: [KeyWrap]) {
        self.revoke = revoke
        self.keyWraps = keyWraps
    }
}

public struct RevokeDeviceResponse: Codable, Equatable, Sendable {
    public var revokedDeviceId: String
    public var currentEpoch: Int

    enum CodingKeys: String, CodingKey {
        case revokedDeviceId = "revoked_device_id"
        case currentEpoch = "current_epoch"
    }
}

public struct KeyWrapsResponse: Codable, Equatable, Sendable {
    public var vaultId: String
    public var currentEpoch: Int
    public var keyWraps: [KeyWrap]

    enum CodingKeys: String, CodingKey {
        case vaultId = "vault_id"
        case currentEpoch = "current_epoch"
        case keyWraps = "key_wraps"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.vaultId = try c.decode(String.self, forKey: .vaultId)
        self.currentEpoch = try c.decodeIfPresent(Int.self, forKey: .currentEpoch) ?? 0
        self.keyWraps = try c.decodeIfPresent([KeyWrap].self, forKey: .keyWraps) ?? []
    }
}

public struct BlobUploadResponse: Codable, Equatable, Sendable {
    public var blobId: String
    public var size: Int
    public var sha256: String

    enum CodingKeys: String, CodingKey {
        case blobId = "blob_id"
        case size
        case sha256
    }
}

public struct CreateItemResponse: Codable, Equatable, Sendable {
    public var itemId: String
    public var seq: Int64
    public var createdAt: Int64

    enum CodingKeys: String, CodingKey {
        case itemId = "item_id"
        case seq
        case createdAt = "created_at"
    }
}

public struct EventsResponse: Codable, Equatable, Sendable {
    public var latestSeq: Int64
    public var events: [SyncEvent]

    enum CodingKeys: String, CodingKey {
        case latestSeq = "latest_seq"
        case events
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.latestSeq = try c.decodeIfPresent(Int64.self, forKey: .latestSeq) ?? 0
        self.events = try c.decodeIfPresent([SyncEvent].self, forKey: .events) ?? []
    }
}

public struct DeleteItemResponse: Codable, Equatable, Sendable {
    public var deleted: Bool
    public var itemId: String

    enum CodingKeys: String, CodingKey {
        case deleted
        case itemId = "item_id"
    }
}
