import Foundation
import Darwin

public enum KeyStoreError: Error, LocalizedError, Sendable {
    case ioFailed(String)
    case encodingFailed(String)

    public var errorDescription: String? {
        switch self {
        case .ioFailed(let message):
            return "KeyStore I/O error: \(message)"
        case .encodingFailed(let message):
            return "KeyStore encoding error: \(message)"
        }
    }
}

public final class KeyStore: @unchecked Sendable {
    public static var defaultDirectoryURL: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".snapbeam", isDirectory: true)
    }

    public let directoryURL: URL
    public let identityFileURL: URL
    public let inboxDirectoryURL: URL

    private let lock = NSLock()
    private var cachedState: VaultState

    public init(directoryURL: URL = KeyStore.defaultDirectoryURL, defaultDeviceName: String? = nil) throws {
        self.directoryURL = directoryURL
        self.identityFileURL = directoryURL.appendingPathComponent("identity.json", isDirectory: false)
        self.inboxDirectoryURL = directoryURL.appendingPathComponent("inbox", isDirectory: true)

        try Self.ensureSecureDirectory(directoryURL)

        if FileManager.default.fileExists(atPath: identityFileURL.path) {
            try Self.enforceFilePermissions(identityFileURL, mode: 0o600)
            let data = try Data(contentsOf: identityFileURL)
            let decoder = JSONDecoder()
            self.cachedState = try decoder.decode(VaultState.self, from: data)
        } else {
            let resolvedName = defaultDeviceName
                ?? Host.current().localizedName
                ?? ProcessInfo.processInfo.hostName
            let identity = SnapBeamCrypto.generateIdentity(name: resolvedName.isEmpty ? "Mac" : resolvedName)
            let initial = VaultState(identity: identity)
            self.cachedState = initial
            try Self.writeAtomicallySecure(state: initial, to: identityFileURL, directory: directoryURL)
        }
    }

    public var state: VaultState {
        lock.lock()
        defer { lock.unlock() }
        return cachedState
    }

    public var identity: DeviceIdentity {
        state.identity
    }

    public func update(_ mutate: (inout VaultState) -> Void) throws {
        lock.lock()
        defer { lock.unlock() }
        var next = cachedState
        mutate(&next)
        try Self.writeAtomicallySecure(state: next, to: identityFileURL, directory: directoryURL)
        cachedState = next
    }

    public func save(_ newState: VaultState) throws {
        lock.lock()
        defer { lock.unlock() }
        try Self.writeAtomicallySecure(state: newState, to: identityFileURL, directory: directoryURL)
        cachedState = newState
    }

    public func epochKeyData(for epoch: Int) throws -> Data {
        lock.lock()
        let b64 = cachedState.epochKeys[epoch]
        lock.unlock()
        guard let b64 else {
            throw CryptoError.missingEpochKey(epoch)
        }
        return try SnapBeamCrypto.decodeBase64(b64, label: "epoch_key_\(epoch)")
    }

    public func ensureInboxDirectory() throws -> URL {
        try Self.ensureSecureDirectory(inboxDirectoryURL)
        return inboxDirectoryURL
    }

    public func saveInboxFile(data: Data, timestampMs: Int64, originalFilename: String, mime: String) throws -> URL {
        let inbox = try ensureInboxDirectory()
        let safeName = Self.sanitizeFilename(originalFilename, mime: mime)
        var candidate = inbox.appendingPathComponent("\(timestampMs)_\(safeName)", isDirectory: false)
        var suffix = 1
        while FileManager.default.fileExists(atPath: candidate.path) {
            candidate = inbox.appendingPathComponent("\(timestampMs)_\(suffix)_\(safeName)", isDirectory: false)
            suffix += 1
        }
        try data.write(to: candidate, options: .atomic)
        try Self.enforceFilePermissions(candidate, mode: 0o600)
        return candidate
    }

    public static func sanitizeFilename(_ raw: String, mime: String) -> String {
        let base = URL(fileURLWithPath: raw).lastPathComponent
        let trimmed = base.trimmingCharacters(in: .whitespacesAndNewlines)
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "._-"))
        let sanitizedScalars = trimmed.unicodeScalars.map { scalar -> UnicodeScalar in
            allowed.contains(scalar) ? scalar : "_"
        }
        var cleaned = String(String.UnicodeScalarView(sanitizedScalars))
        while cleaned.contains("..") {
            cleaned = cleaned.replacingOccurrences(of: "..", with: "_")
        }
        cleaned = cleaned.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        if cleaned.isEmpty {
            return defaultFilename(forMime: mime)
        }
        return String(cleaned.prefix(120))
    }

    private static func defaultFilename(forMime mime: String) -> String {
        let lowered = mime.lowercased()
        if lowered.contains("png") { return "image.png" }
        if lowered.contains("jpeg") || lowered.contains("jpg") { return "image.jpg" }
        if lowered.contains("tiff") { return "image.tiff" }
        if lowered.contains("webp") { return "image.webp" }
        if lowered.contains("gif") { return "image.gif" }
        if lowered.contains("pdf") { return "document.pdf" }
        if lowered.contains("text/plain") { return "note.txt" }
        return "file.bin"
    }

    private static func ensureSecureDirectory(_ url: URL) throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: url.path) {
            try fm.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
    }

    private static func enforceFilePermissions(_ url: URL, mode: Int16) throws {
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
    }

    private static func writeAtomicallySecure(state: VaultState, to fileURL: URL, directory: URL) throws {
        try ensureSecureDirectory(directory)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(state)

        let tempURL = directory.appendingPathComponent(".identity.tmp.\(UUID().uuidString)", isDirectory: false)
        let created = FileManager.default.createFile(
            atPath: tempURL.path,
            contents: nil,
            attributes: [.posixPermissions: 0o600]
        )
        guard created else {
            throw KeyStoreError.ioFailed("Failed to create temporary file at \(tempURL.path)")
        }
        do {
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tempURL.path)
            try data.write(to: tempURL, options: [])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tempURL.path)
            if Darwin.rename(tempURL.path, fileURL.path) != 0 {
                let code = errno
                throw KeyStoreError.ioFailed("rename failed with errno \(code)")
            }
            try enforceFilePermissions(fileURL, mode: 0o600)
        } catch {
            try? FileManager.default.removeItem(at: tempURL)
            throw error
        }
    }
}
