import CryptoKit
import Foundation

public enum CryptoError: Error, LocalizedError, Sendable, Equatable {
    case invalidBase64(String)
    case invalidKeyLength(expected: Int, actual: Int)
    case invalidNonceLength(expected: Int, actual: Int)
    case invalidCiphertextLength
    case invalidSignature
    case contentHashMismatch
    case ciphertextHashMismatch
    case invalidPlaintextFrame(String)
    case decryptionFailed
    case missingEpochKey(Int)

    public var errorDescription: String? {
        switch self {
        case .invalidBase64(let label):
            return "Invalid base64 encoding for \(label)"
        case .invalidKeyLength(let expected, let actual):
            return "Invalid key length: expected \(expected) bytes, got \(actual)"
        case .invalidNonceLength(let expected, let actual):
            return "Invalid nonce length: expected \(expected) bytes, got \(actual)"
        case .invalidCiphertextLength:
            return "Ciphertext shorter than 16-byte GCM tag"
        case .invalidSignature:
            return "Ed25519 signature verification failed"
        case .contentHashMismatch:
            return "Decrypted content SHA-256 mismatch"
        case .ciphertextHashMismatch:
            return "Ciphertext SHA-256 mismatch"
        case .invalidPlaintextFrame(let reason):
            return "Invalid plaintext frame: \(reason)"
        case .decryptionFailed:
            return "AES-GCM decryption failed"
        case .missingEpochKey(let epoch):
            return "Missing EpochKey for epoch \(epoch)"
        }
    }
}

public enum SnapBeamCrypto {
    public static let inlineCiphertextLimit = 65_536
    public static let maxBlobSize = 26_214_400
    public static let gcmNonceSize = 12
    public static let gcmTagSize = 16
    public static let keySize = 32

    private static let keyWrapSalt = Data("snapbeam-keywrap-salt-v1".utf8)
    private static let itemSalt = Data("snapbeam-item-salt-v1".utf8)

    // MARK: - Identity & Random Primitives

    public static func generateIdentity(
        deviceId: String = UUID().uuidString.lowercased(),
        name: String,
        platform: String = DevicePlatform.macos.rawValue
    ) -> DeviceIdentity {
        let signKey = Curve25519.Signing.PrivateKey()
        let kxKey = Curve25519.KeyAgreement.PrivateKey()
        return DeviceIdentity(
            deviceId: deviceId,
            name: name,
            platform: platform,
            signPrivB64: signKey.rawRepresentation.base64EncodedString(),
            signPubB64: signKey.publicKey.rawRepresentation.base64EncodedString(),
            kxPrivB64: kxKey.rawRepresentation.base64EncodedString(),
            kxPubB64: kxKey.publicKey.rawRepresentation.base64EncodedString()
        )
    }

    public static func generateSymmetricKey() -> Data {
        let key = SymmetricKey(size: .bits256)
        return key.withUnsafeBytes { Data($0) }
    }

    public static func generateNonce() -> Data {
        Data(AES.GCM.Nonce())
    }

    // MARK: - Encoding & Hashing

    public static func decodeBase64(_ value: String, label: String = "data") throws -> Data {
        guard let data = Data(base64Encoded: value) else {
            throw CryptoError.invalidBase64(label)
        }
        return data
    }

    public static func sha256Data(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    public static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Ed25519 Signing & Verification

    public static func sign(message: Data, privateKeyRaw: Data) throws -> Data {
        guard privateKeyRaw.count == keySize else {
            throw CryptoError.invalidKeyLength(expected: keySize, actual: privateKeyRaw.count)
        }
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: privateKeyRaw)
        return try key.signature(for: message)
    }

    public static func signCanonical(_ canonical: String, privateKeyB64: String) throws -> String {
        let privRaw = try decodeBase64(privateKeyB64, label: "sign_priv")
        let sig = try sign(message: Data(canonical.utf8), privateKeyRaw: privRaw)
        return sig.base64EncodedString()
    }

    public static func verify(signature: Data, message: Data, publicKeyRaw: Data) -> Bool {
        guard publicKeyRaw.count == keySize, signature.count == 64 else {
            return false
        }
        guard let pubKey = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKeyRaw) else {
            return false
        }
        return pubKey.isValidSignature(signature, for: message)
    }

    public static func verifyCanonical(_ canonical: String, signatureB64: String, publicKeyB64: String) -> Bool {
        guard let sig = Data(base64Encoded: signatureB64),
              let pub = Data(base64Encoded: publicKeyB64) else {
            return false
        }
        return verify(signature: sig, message: Data(canonical.utf8), publicKeyRaw: pub)
    }

    // MARK: - X25519 & HKDF-SHA256

    public static func ecdhSharedSecret(privateKeyRaw: Data, peerPublicKeyRaw: Data) throws -> Data {
        guard privateKeyRaw.count == keySize else {
            throw CryptoError.invalidKeyLength(expected: keySize, actual: privateKeyRaw.count)
        }
        guard peerPublicKeyRaw.count == keySize else {
            throw CryptoError.invalidKeyLength(expected: keySize, actual: peerPublicKeyRaw.count)
        }
        let priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKeyRaw)
        let pub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPublicKeyRaw)
        let shared = try priv.sharedSecretFromKeyAgreement(with: pub)
        return shared.withUnsafeBytes { Data($0) }
    }

    public static func hkdfSHA256(ikm: Data, salt: Data, info: Data, outputByteCount: Int = keySize) -> Data {
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm),
            salt: salt,
            info: info,
            outputByteCount: outputByteCount
        )
        return derived.withUnsafeBytes { Data($0) }
    }

    // MARK: - AES-256-GCM (ciphertext || 16B tag)

    public static func aesGCMEncrypt(key: Data, nonce: Data, plaintext: Data, aad: Data) throws -> Data {
        guard key.count == keySize else {
            throw CryptoError.invalidKeyLength(expected: keySize, actual: key.count)
        }
        guard nonce.count == gcmNonceSize else {
            throw CryptoError.invalidNonceLength(expected: gcmNonceSize, actual: nonce.count)
        }
        let aesNonce = try AES.GCM.Nonce(data: nonce)
        let sealedBox = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key), nonce: aesNonce, authenticating: aad)
        var result = Data(capacity: sealedBox.ciphertext.count + sealedBox.tag.count)
        result.append(sealedBox.ciphertext)
        result.append(sealedBox.tag)
        return result
    }

    public static func aesGCMDecrypt(key: Data, nonce: Data, ciphertextAndTag: Data, aad: Data) throws -> Data {
        guard key.count == keySize else {
            throw CryptoError.invalidKeyLength(expected: keySize, actual: key.count)
        }
        guard nonce.count == gcmNonceSize else {
            throw CryptoError.invalidNonceLength(expected: gcmNonceSize, actual: nonce.count)
        }
        guard ciphertextAndTag.count >= gcmTagSize else {
            throw CryptoError.invalidCiphertextLength
        }
        let splitIndex = ciphertextAndTag.count - gcmTagSize
        let ciphertext = ciphertextAndTag.prefix(splitIndex)
        let tag = ciphertextAndTag.suffix(gcmTagSize)
        let aesNonce = try AES.GCM.Nonce(data: nonce)
        let sealedBox = try AES.GCM.SealedBox(nonce: aesNonce, ciphertext: ciphertext, tag: tag)
        do {
            return try AES.GCM.open(sealedBox, using: SymmetricKey(data: key), authenticating: aad)
        } catch {
            throw CryptoError.decryptionFailed
        }
    }

    // MARK: - 3.1 HTTP / WS Auth Signature

    public static func authCanonical(
        method: String,
        pathWithQuery: String,
        bodySha256Hex: String,
        timestampMs: Int64,
        nonce: String
    ) -> String {
        [
            "snapbeam-auth-v1",
            method.uppercased(),
            pathWithQuery,
            bodySha256Hex,
            String(timestampMs),
            nonce
        ].joined(separator: "\n")
    }

    public static func signAuthRequest(
        identity: DeviceIdentity,
        method: String,
        pathWithQuery: String,
        body: Data,
        timestampMs: Int64,
        nonce: String
    ) throws -> String {
        let bodyHash = sha256Hex(body)
        let canonical = authCanonical(
            method: method,
            pathWithQuery: pathWithQuery,
            bodySha256Hex: bodyHash,
            timestampMs: timestampMs,
            nonce: nonce
        )
        return try signCanonical(canonical, privateKeyB64: identity.signPrivB64)
    }

    // MARK: - 3.2 DeviceCert & Register Signature

    public static func deviceCertCanonical(
        vaultId: String,
        deviceId: String,
        platform: String,
        signPubB64: String,
        kxPubB64: String,
        issuerDeviceId: String,
        issuedAt: Int64
    ) -> String {
        [
            "snapbeam-device-cert-v1",
            vaultId,
            deviceId,
            platform,
            signPubB64,
            kxPubB64,
            issuerDeviceId,
            String(issuedAt)
        ].joined(separator: "\n")
    }

    public static func signDeviceCert(
        vaultId: String,
        deviceId: String,
        platform: String,
        signPubB64: String,
        kxPubB64: String,
        issuerIdentity: DeviceIdentity,
        issuedAt: Int64
    ) throws -> DeviceCert {
        let canonical = deviceCertCanonical(
            vaultId: vaultId,
            deviceId: deviceId,
            platform: platform,
            signPubB64: signPubB64,
            kxPubB64: kxPubB64,
            issuerDeviceId: issuerIdentity.deviceId,
            issuedAt: issuedAt
        )
        let sig = try signCanonical(canonical, privateKeyB64: issuerIdentity.signPrivB64)
        return DeviceCert(
            vaultId: vaultId,
            deviceId: deviceId,
            platform: platform,
            signPub: signPubB64,
            kxPub: kxPubB64,
            issuerDeviceId: issuerIdentity.deviceId,
            issuedAt: issuedAt,
            signature: sig
        )
    }

    public static func verifyDeviceCert(_ cert: DeviceCert, issuerSignPubB64: String) -> Bool {
        let canonical = deviceCertCanonical(
            vaultId: cert.vaultId,
            deviceId: cert.deviceId,
            platform: cert.platform,
            signPubB64: cert.signPub,
            kxPubB64: cert.kxPub,
            issuerDeviceId: cert.issuerDeviceId,
            issuedAt: cert.issuedAt
        )
        return verifyCanonical(canonical, signatureB64: cert.signature, publicKeyB64: issuerSignPubB64)
    }

    public static func registerCanonical(
        pairCode: String,
        deviceId: String,
        platform: String,
        name: String,
        signPubB64: String,
        kxPubB64: String,
        issuedAt: Int64
    ) -> String {
        [
            "snapbeam-register-v1",
            pairCode,
            deviceId,
            platform,
            name,
            signPubB64,
            kxPubB64,
            String(issuedAt)
        ].joined(separator: "\n")
    }

    public static func signRegisterRequest(
        pairCode: String,
        identity: DeviceIdentity,
        issuedAt: Int64
    ) throws -> RegisterDeviceRequest {
        let canonical = registerCanonical(
            pairCode: pairCode,
            deviceId: identity.deviceId,
            platform: identity.platform,
            name: identity.name,
            signPubB64: identity.signPubB64,
            kxPubB64: identity.kxPubB64,
            issuedAt: issuedAt
        )
        let sig = try signCanonical(canonical, privateKeyB64: identity.signPrivB64)
        return RegisterDeviceRequest(
            pairCode: pairCode,
            deviceId: identity.deviceId,
            name: identity.name,
            platform: identity.platform,
            signPub: identity.signPubB64,
            kxPub: identity.kxPubB64,
            issuedAt: issuedAt,
            signature: sig
        )
    }

    public static func verifyRegisterRequest(_ req: RegisterDeviceRequest) -> Bool {
        let canonical = registerCanonical(
            pairCode: req.pairCode,
            deviceId: req.deviceId,
            platform: req.platform,
            name: req.name,
            signPubB64: req.signPub,
            kxPubB64: req.kxPub,
            issuedAt: req.issuedAt
        )
        return verifyCanonical(canonical, signatureB64: req.signature, publicKeyB64: req.signPub)
    }

    // MARK: - 3.3 6-Digit SAS Safety Number

    public static func sasInput(
        vaultId: String,
        deviceId: String,
        signPubB64: String,
        kxPubB64: String
    ) -> String {
        [
            "snapbeam-sas-v1",
            vaultId,
            deviceId,
            signPubB64,
            kxPubB64
        ].joined(separator: "\n")
    }

    public static func computeSAS(
        vaultId: String,
        deviceId: String,
        signPubB64: String,
        kxPubB64: String
    ) -> String {
        let input = sasInput(
            vaultId: vaultId,
            deviceId: deviceId,
            signPubB64: signPubB64,
            kxPubB64: kxPubB64
        )
        let hash = sha256Data(Data(input.utf8))
        let prefixVal = (UInt32(hash[0]) << 24)
            | (UInt32(hash[1]) << 16)
            | (UInt32(hash[2]) << 8)
            | UInt32(hash[3])
        let codeNum = prefixVal % 1_000_000
        return String(format: "%06u", codeNum)
    }

    // MARK: - 3.4 EpochKey KeyWrap

    public static func deriveWrapKey(
        sharedSecret: Data,
        vaultId: String,
        epoch: Int,
        targetDeviceId: String
    ) -> Data {
        let info = Data("snapbeam-keywrap-v1:\(vaultId):\(epoch):\(targetDeviceId)".utf8)
        return hkdfSHA256(ikm: sharedSecret, salt: keyWrapSalt, info: info, outputByteCount: keySize)
    }

    public static func keyWrapAAD(
        vaultId: String,
        epoch: Int,
        senderDeviceId: String,
        targetDeviceId: String
    ) -> Data {
        Data("keywrap:\(vaultId):\(epoch):\(senderDeviceId):\(targetDeviceId)".utf8)
    }

    public static func keyWrapSigCanonical(
        vaultId: String,
        epoch: Int,
        senderDeviceId: String,
        targetDeviceId: String,
        ephPubB64: String,
        nonceB64: String,
        ciphertextB64: String
    ) -> String {
        [
            "snapbeam-keywrap-sig-v1",
            vaultId,
            String(epoch),
            senderDeviceId,
            targetDeviceId,
            ephPubB64,
            nonceB64,
            ciphertextB64
        ].joined(separator: "\n")
    }

    public static func wrapEpochKey(
        epochKey: Data,
        vaultId: String,
        epoch: Int,
        senderIdentity: DeviceIdentity,
        targetDeviceId: String,
        targetKxPubB64: String,
        ephemeralPrivateKeyRaw: Data? = nil,
        nonce: Data? = nil
    ) throws -> KeyWrap {
        guard epochKey.count == keySize else {
            throw CryptoError.invalidKeyLength(expected: keySize, actual: epochKey.count)
        }
        let ephPriv: Curve25519.KeyAgreement.PrivateKey
        if let ephemeralPrivateKeyRaw {
            guard ephemeralPrivateKeyRaw.count == keySize else {
                throw CryptoError.invalidKeyLength(expected: keySize, actual: ephemeralPrivateKeyRaw.count)
            }
            ephPriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: ephemeralPrivateKeyRaw)
        } else {
            ephPriv = Curve25519.KeyAgreement.PrivateKey()
        }
        let ephPubB64 = ephPriv.publicKey.rawRepresentation.base64EncodedString()
        let targetKxPub = try decodeBase64(targetKxPubB64, label: "target_kx_pub")
        let shared = try ecdhSharedSecret(privateKeyRaw: ephPriv.rawRepresentation, peerPublicKeyRaw: targetKxPub)
        let wrapKey = deriveWrapKey(sharedSecret: shared, vaultId: vaultId, epoch: epoch, targetDeviceId: targetDeviceId)
        let nonceData = nonce ?? generateNonce()
        let aad = keyWrapAAD(
            vaultId: vaultId,
            epoch: epoch,
            senderDeviceId: senderIdentity.deviceId,
            targetDeviceId: targetDeviceId
        )
        let ciphertext = try aesGCMEncrypt(key: wrapKey, nonce: nonceData, plaintext: epochKey, aad: aad)
        let nonceB64 = nonceData.base64EncodedString()
        let ciphertextB64 = ciphertext.base64EncodedString()
        let canonical = keyWrapSigCanonical(
            vaultId: vaultId,
            epoch: epoch,
            senderDeviceId: senderIdentity.deviceId,
            targetDeviceId: targetDeviceId,
            ephPubB64: ephPubB64,
            nonceB64: nonceB64,
            ciphertextB64: ciphertextB64
        )
        let signature = try signCanonical(canonical, privateKeyB64: senderIdentity.signPrivB64)
        return KeyWrap(
            vaultId: vaultId,
            epoch: epoch,
            senderDeviceId: senderIdentity.deviceId,
            targetDeviceId: targetDeviceId,
            ephPub: ephPubB64,
            nonce: nonceB64,
            ciphertext: ciphertextB64,
            signature: signature
        )
    }

    public static func unwrapEpochKey(
        _ wrap: KeyWrap,
        recipientKxPrivB64: String,
        senderSignPubB64: String
    ) throws -> Data {
        let canonical = keyWrapSigCanonical(
            vaultId: wrap.vaultId,
            epoch: wrap.epoch,
            senderDeviceId: wrap.senderDeviceId,
            targetDeviceId: wrap.targetDeviceId,
            ephPubB64: wrap.ephPub,
            nonceB64: wrap.nonce,
            ciphertextB64: wrap.ciphertext
        )
        guard verifyCanonical(canonical, signatureB64: wrap.signature, publicKeyB64: senderSignPubB64) else {
            throw CryptoError.invalidSignature
        }
        let myKxPriv = try decodeBase64(recipientKxPrivB64, label: "kx_priv")
        let ephPub = try decodeBase64(wrap.ephPub, label: "eph_pub")
        let nonce = try decodeBase64(wrap.nonce, label: "nonce")
        let ciphertext = try decodeBase64(wrap.ciphertext, label: "ciphertext")

        let shared = try ecdhSharedSecret(privateKeyRaw: myKxPriv, peerPublicKeyRaw: ephPub)
        let wrapKey = deriveWrapKey(
            sharedSecret: shared,
            vaultId: wrap.vaultId,
            epoch: wrap.epoch,
            targetDeviceId: wrap.targetDeviceId
        )
        let aad = keyWrapAAD(
            vaultId: wrap.vaultId,
            epoch: wrap.epoch,
            senderDeviceId: wrap.senderDeviceId,
            targetDeviceId: wrap.targetDeviceId
        )
        let epochKey = try aesGCMDecrypt(key: wrapKey, nonce: nonce, ciphertextAndTag: ciphertext, aad: aad)
        guard epochKey.count == keySize else {
            throw CryptoError.invalidKeyLength(expected: keySize, actual: epochKey.count)
        }
        return epochKey
    }

    // MARK: - 3.5 SyncItem Encryption & Signing

    public static func deriveItemKey(epochKey: Data, vaultId: String, itemId: String) throws -> Data {
        guard epochKey.count == keySize else {
            throw CryptoError.invalidKeyLength(expected: keySize, actual: epochKey.count)
        }
        let info = Data("snapbeam-item-key-v1:\(vaultId):\(itemId)".utf8)
        return hkdfSHA256(ikm: epochKey, salt: itemSalt, info: info, outputByteCount: keySize)
    }

    public static func encodeMetaJSON(_ meta: ItemMeta) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        return try encoder.encode(meta)
    }

    public static func encodePlaintextFrame(meta: ItemMeta, rawContent: Data) throws -> Data {
        let metaData = try encodeMetaJSON(meta)
        return encodePlaintextFrame(metaJSONData: metaData, rawContent: rawContent)
    }

    public static func encodePlaintextFrame(metaJSONData: Data, rawContent: Data) -> Data {
        var frame = Data(capacity: 4 + metaJSONData.count + rawContent.count)
        var lenBE = UInt32(metaJSONData.count).bigEndian
        withUnsafeBytes(of: &lenBE) { frame.append(contentsOf: $0) }
        frame.append(metaJSONData)
        frame.append(rawContent)
        return frame
    }

    public static func decodePlaintextFrame(_ frame: Data) throws -> (meta: ItemMeta, rawContent: Data) {
        guard frame.count >= 4 else {
            throw CryptoError.invalidPlaintextFrame("Frame shorter than 4 bytes")
        }
        let metaLen = Int(
            (UInt32(frame[frame.startIndex]) << 24)
            | (UInt32(frame[frame.startIndex + 1]) << 16)
            | (UInt32(frame[frame.startIndex + 2]) << 8)
            | UInt32(frame[frame.startIndex + 3])
        )
        let metaStart = frame.startIndex + 4
        guard metaLen > 0, metaStart + metaLen <= frame.endIndex else {
            throw CryptoError.invalidPlaintextFrame("Invalid metadata length \(metaLen)")
        }
        let metaData = frame[metaStart ..< (metaStart + metaLen)]
        let rawContent = Data(frame[(metaStart + metaLen)...])
        let meta = try JSONDecoder().decode(ItemMeta.self, from: Data(metaData))
        let actualSha = sha256Hex(rawContent)
        guard actualSha == meta.contentSha256 else {
            throw CryptoError.contentHashMismatch
        }
        return (meta, rawContent)
    }

    public static func itemAAD(
        vaultId: String,
        itemId: String,
        senderDeviceId: String,
        epoch: Int,
        kind: ItemKind
    ) -> Data {
        Data("item:\(vaultId):\(itemId):\(senderDeviceId):\(epoch):\(kind.rawValue)".utf8)
    }

    public static func itemSigCanonical(
        vaultId: String,
        itemId: String,
        senderDeviceId: String,
        epoch: Int,
        kind: ItemKind,
        blobId: String,
        nonceB64: String,
        ciphertextSha256Hex: String,
        expiresAt: Int64,
        burnAfterRead: Bool
    ) -> String {
        [
            "snapbeam-item-v1",
            vaultId,
            itemId,
            senderDeviceId,
            String(epoch),
            kind.rawValue,
            blobId,
            nonceB64,
            ciphertextSha256Hex,
            String(expiresAt),
            burnAfterRead ? "true" : "false"
        ].joined(separator: "\n")
    }

    public struct EncryptedItemBundle: Sendable {
        public let item: SyncItem
        public let ciphertext: Data
        public let meta: ItemMeta
        public let isBlobUploadRequired: Bool
    }

    public static func encryptAndSignSyncItem(
        itemId: String = UUID().uuidString.lowercased(),
        vaultId: String,
        senderIdentity: DeviceIdentity,
        epoch: Int,
        epochKey: Data,
        kind: ItemKind,
        rawContent: Data,
        mime: String,
        filename: String = "",
        originApp: String = "",
        route: ItemRoute,
        burnAfterRead: Bool = false,
        expiresAt: Int64,
        blobIdProvider: () -> String = { UUID().uuidString.lowercased() },
        nonce: Data? = nil
    ) throws -> EncryptedItemBundle {
        let contentSha = sha256Hex(rawContent)
        let meta = ItemMeta(
            mime: mime,
            filename: filename,
            originApp: originApp,
            contentSha256: contentSha,
            route: route,
            burnAfterRead: burnAfterRead
        )
        let frame = try encodePlaintextFrame(meta: meta, rawContent: rawContent)
        let itemKey = try deriveItemKey(epochKey: epochKey, vaultId: vaultId, itemId: itemId)
        let nonceData = nonce ?? generateNonce()
        let aad = itemAAD(
            vaultId: vaultId,
            itemId: itemId,
            senderDeviceId: senderIdentity.deviceId,
            epoch: epoch,
            kind: kind
        )
        let ciphertext = try aesGCMEncrypt(key: itemKey, nonce: nonceData, plaintext: frame, aad: aad)
        let ciphertextSha = sha256Hex(ciphertext)
        let nonceB64 = nonceData.base64EncodedString()

        let isBlob = ciphertext.count > inlineCiphertextLimit
        let blobId = isBlob ? blobIdProvider() : ""
        let blobSize = isBlob ? ciphertext.count : 0
        let inlinePayload = isBlob ? "" : ciphertext.base64EncodedString()

        let canonical = itemSigCanonical(
            vaultId: vaultId,
            itemId: itemId,
            senderDeviceId: senderIdentity.deviceId,
            epoch: epoch,
            kind: kind,
            blobId: blobId,
            nonceB64: nonceB64,
            ciphertextSha256Hex: ciphertextSha,
            expiresAt: expiresAt,
            burnAfterRead: burnAfterRead
        )
        let signature = try signCanonical(canonical, privateKeyB64: senderIdentity.signPrivB64)
        let syncItem = SyncItem(
            itemId: itemId,
            vaultId: vaultId,
            senderDeviceId: senderIdentity.deviceId,
            epoch: epoch,
            kind: kind,
            blobId: blobId,
            blobSize: blobSize,
            inlinePayload: inlinePayload,
            nonce: nonceB64,
            ciphertextSha256: ciphertextSha,
            expiresAt: expiresAt,
            burnAfterRead: burnAfterRead,
            signature: signature
        )
        return EncryptedItemBundle(
            item: syncItem,
            ciphertext: ciphertext,
            meta: meta,
            isBlobUploadRequired: isBlob
        )
    }

    public static func verifySyncItemSignature(_ item: SyncItem, senderSignPubB64: String) -> Bool {
        let canonical = itemSigCanonical(
            vaultId: item.vaultId,
            itemId: item.itemId,
            senderDeviceId: item.senderDeviceId,
            epoch: item.epoch,
            kind: item.kind,
            blobId: item.blobId,
            nonceB64: item.nonce,
            ciphertextSha256Hex: item.ciphertextSha256,
            expiresAt: item.expiresAt,
            burnAfterRead: item.burnAfterRead
        )
        return verifyCanonical(canonical, signatureB64: item.signature, publicKeyB64: senderSignPubB64)
    }

    public static func verifyAndDecryptSyncItem(
        _ item: SyncItem,
        ciphertext: Data,
        epochKey: Data,
        senderSignPubB64: String
    ) throws -> (meta: ItemMeta, rawContent: Data) {
        guard verifySyncItemSignature(item, senderSignPubB64: senderSignPubB64) else {
            throw CryptoError.invalidSignature
        }
        guard sha256Hex(ciphertext) == item.ciphertextSha256 else {
            throw CryptoError.ciphertextHashMismatch
        }
        let itemKey = try deriveItemKey(epochKey: epochKey, vaultId: item.vaultId, itemId: item.itemId)
        let nonce = try decodeBase64(item.nonce, label: "item_nonce")
        let aad = itemAAD(
            vaultId: item.vaultId,
            itemId: item.itemId,
            senderDeviceId: item.senderDeviceId,
            epoch: item.epoch,
            kind: item.kind
        )
        let frame = try aesGCMDecrypt(key: itemKey, nonce: nonce, ciphertextAndTag: ciphertext, aad: aad)
        return try decodePlaintextFrame(frame)
    }

    // MARK: - 3.6 Revoke Statement

    public static func revokeCanonical(
        vaultId: String,
        targetDeviceId: String,
        newEpoch: Int,
        issuerDeviceId: String,
        issuedAt: Int64
    ) -> String {
        [
            "snapbeam-revoke-v1",
            vaultId,
            targetDeviceId,
            String(newEpoch),
            issuerDeviceId,
            String(issuedAt)
        ].joined(separator: "\n")
    }

    public static func signRevokeStatement(
        vaultId: String,
        targetDeviceId: String,
        newEpoch: Int,
        issuerIdentity: DeviceIdentity,
        issuedAt: Int64
    ) throws -> RevokeStatement {
        let canonical = revokeCanonical(
            vaultId: vaultId,
            targetDeviceId: targetDeviceId,
            newEpoch: newEpoch,
            issuerDeviceId: issuerIdentity.deviceId,
            issuedAt: issuedAt
        )
        let signature = try signCanonical(canonical, privateKeyB64: issuerIdentity.signPrivB64)
        return RevokeStatement(
            vaultId: vaultId,
            targetDeviceId: targetDeviceId,
            newEpoch: newEpoch,
            issuerDeviceId: issuerIdentity.deviceId,
            issuedAt: issuedAt,
            signature: signature
        )
    }

    public static func verifyRevokeStatement(_ stmt: RevokeStatement, issuerSignPubB64: String) -> Bool {
        let canonical = revokeCanonical(
            vaultId: stmt.vaultId,
            targetDeviceId: stmt.targetDeviceId,
            newEpoch: stmt.newEpoch,
            issuerDeviceId: stmt.issuerDeviceId,
            issuedAt: stmt.issuedAt
        )
        return verifyCanonical(canonical, signatureB64: stmt.signature, publicKeyB64: issuerSignPubB64)
    }
}
