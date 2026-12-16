import CryptoKit
import Foundation
import XCTest
@testable import SnapBeamCore

private struct VectorFile: Decodable {
    struct DeviceVec: Decodable {
        let device_id: String
        let platform: String
        let name: String
        let sign_priv_b64: String
        let sign_pub_b64: String
        let kx_priv_b64: String
        let kx_pub_b64: String

        var identity: DeviceIdentity {
            DeviceIdentity(
                deviceId: device_id,
                name: name,
                platform: platform,
                signPrivB64: sign_priv_b64,
                signPubB64: sign_pub_b64,
                kxPrivB64: kx_priv_b64,
                kxPubB64: kx_pub_b64
            )
        }
    }

    struct AuthVec: Decodable {
        let body_b64: String
        let body_sha256_hex: String
        let canonical: String
        let method: String
        let nonce: String
        let path: String
        let signature_b64: String
        let timestamp_ms: Int64
    }

    struct DeviceCertVec: Decodable {
        let canonical: String
        let device_id: String
        let issued_at: Int64
        let issuer_device_id: String
        let platform: String
        let signature_b64: String
        let vault_id: String
    }

    struct KeyWrapVec: Decodable {
        let aad: String
        let ciphertext_b64: String
        let eph_priv_b64: String
        let eph_pub_b64: String
        let epoch: Int
        let epoch_key_b64: String
        let nonce_b64: String
        let sender_device_id: String
        let shared_secret_b64: String
        let sig_canonical: String
        let signature_b64: String
        let target_device_id: String
        let wrap_key_b64: String
    }

    struct ItemEncryptionVec: Decodable {
        let aad: String
        let blob_id: String
        let burn_after_read: Bool
        let ciphertext_b64: String
        let ciphertext_sha256_hex: String
        let epoch: Int
        let expires_at: Int64
        let item_id: String
        let item_key_b64: String
        let kind: String
        let meta_json: String
        let nonce_b64: String
        let plaintext_frame_b64: String
        let raw_content_b64: String
        let sender_device_id: String
        let sig_canonical: String
        let signature_b64: String
    }

    struct RevokeVec: Decodable {
        let canonical: String
        let issued_at: Int64
        let issuer_device_id: String
        let new_epoch: Int
        let signature_b64: String
        let target_device_id: String
    }

    struct SASVec: Decodable {
        let input: String
        let sas_code: String
    }

    let vault_id: String
    let alice: DeviceVec
    let bob: DeviceVec
    let auth: AuthVec
    let device_cert: DeviceCertVec
    let key_wrap: KeyWrapVec
    let item_encryption: ItemEncryptionVec
    let revoke: RevokeVec
    let sas: SASVec
}

final class CryptoVectorTests: XCTestCase {
    private func loadVectors() throws -> VectorFile {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("docs/crypto_test_vectors.json", isDirectory: false)
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(VectorFile.self, from: data)
    }

    func testAliceAndBobKeyDerivation() throws {
        let vec = try loadVectors()

        for dev in [vec.alice, vec.bob] {
            let signPriv = try Curve25519.Signing.PrivateKey(
                rawRepresentation: SnapBeamCrypto.decodeBase64(dev.sign_priv_b64)
            )
            XCTAssertEqual(signPriv.publicKey.rawRepresentation.base64EncodedString(), dev.sign_pub_b64)

            let kxPriv = try Curve25519.KeyAgreement.PrivateKey(
                rawRepresentation: SnapBeamCrypto.decodeBase64(dev.kx_priv_b64)
            )
            XCTAssertEqual(kxPriv.publicKey.rawRepresentation.base64EncodedString(), dev.kx_pub_b64)
        }
    }

    func testAuthVector() throws {
        let vec = try loadVectors()
        let body = try SnapBeamCrypto.decodeBase64(vec.auth.body_b64)
        XCTAssertEqual(SnapBeamCrypto.sha256Hex(body), vec.auth.body_sha256_hex)

        let canonical = SnapBeamCrypto.authCanonical(
            method: vec.auth.method,
            pathWithQuery: vec.auth.path,
            bodySha256Hex: vec.auth.body_sha256_hex,
            timestampMs: vec.auth.timestamp_ms,
            nonce: vec.auth.nonce
        )
        XCTAssertEqual(canonical, vec.auth.canonical)

        // Verify reference vector signature from Go/RFC8032
        XCTAssertTrue(
            SnapBeamCrypto.verifyCanonical(
                canonical,
                signatureB64: vec.auth.signature_b64,
                publicKeyB64: vec.alice.sign_pub_b64
            )
        )

        // Sign with CryptoKit and verify roundtrip (note CryptoKit uses randomized Ed25519)
        let generatedSig = try SnapBeamCrypto.signAuthRequest(
            identity: vec.alice.identity,
            method: vec.auth.method,
            pathWithQuery: vec.auth.path,
            body: body,
            timestampMs: vec.auth.timestamp_ms,
            nonce: vec.auth.nonce
        )
        XCTAssertTrue(
            SnapBeamCrypto.verifyCanonical(
                canonical,
                signatureB64: generatedSig,
                publicKeyB64: vec.alice.sign_pub_b64
            )
        )
        XCTAssertFalse(
            SnapBeamCrypto.verifyCanonical(
                canonical + "x",
                signatureB64: generatedSig,
                publicKeyB64: vec.alice.sign_pub_b64
            )
        )
    }

    func testDeviceCertVector() throws {
        let vec = try loadVectors()
        let canonical = SnapBeamCrypto.deviceCertCanonical(
            vaultId: vec.device_cert.vault_id,
            deviceId: vec.device_cert.device_id,
            platform: vec.device_cert.platform,
            signPubB64: vec.bob.sign_pub_b64,
            kxPubB64: vec.bob.kx_pub_b64,
            issuerDeviceId: vec.device_cert.issuer_device_id,
            issuedAt: vec.device_cert.issued_at
        )
        XCTAssertEqual(canonical, vec.device_cert.canonical)

        let referenceCert = DeviceCert(
            vaultId: vec.device_cert.vault_id,
            deviceId: vec.device_cert.device_id,
            platform: vec.device_cert.platform,
            signPub: vec.bob.sign_pub_b64,
            kxPub: vec.bob.kx_pub_b64,
            issuerDeviceId: vec.device_cert.issuer_device_id,
            issuedAt: vec.device_cert.issued_at,
            signature: vec.device_cert.signature_b64
        )
        XCTAssertTrue(SnapBeamCrypto.verifyDeviceCert(referenceCert, issuerSignPubB64: vec.alice.sign_pub_b64))

        let signedCert = try SnapBeamCrypto.signDeviceCert(
            vaultId: vec.device_cert.vault_id,
            deviceId: vec.device_cert.device_id,
            platform: vec.device_cert.platform,
            signPubB64: vec.bob.sign_pub_b64,
            kxPubB64: vec.bob.kx_pub_b64,
            issuerIdentity: vec.alice.identity,
            issuedAt: vec.device_cert.issued_at
        )
        XCTAssertTrue(SnapBeamCrypto.verifyDeviceCert(signedCert, issuerSignPubB64: vec.alice.sign_pub_b64))
    }

    func testSASVector() throws {
        let vec = try loadVectors()
        let input = SnapBeamCrypto.sasInput(
            vaultId: vec.vault_id,
            deviceId: vec.bob.device_id,
            signPubB64: vec.bob.sign_pub_b64,
            kxPubB64: vec.bob.kx_pub_b64
        )
        XCTAssertEqual(input, vec.sas.input)

        let code = SnapBeamCrypto.computeSAS(
            vaultId: vec.vault_id,
            deviceId: vec.bob.device_id,
            signPubB64: vec.bob.sign_pub_b64,
            kxPubB64: vec.bob.kx_pub_b64
        )
        XCTAssertEqual(code, vec.sas.sas_code)
    }

    func testKeyWrapVectorAndRoundtrip() throws {
        let vec = try loadVectors()
        let ephPrivRaw = try SnapBeamCrypto.decodeBase64(vec.key_wrap.eph_priv_b64)
        let bobKxPubRaw = try SnapBeamCrypto.decodeBase64(vec.bob.kx_pub_b64)
        let bobKxPrivRaw = try SnapBeamCrypto.decodeBase64(vec.bob.kx_priv_b64)
        let ephPubRaw = try SnapBeamCrypto.decodeBase64(vec.key_wrap.eph_pub_b64)
        let nonceRaw = try SnapBeamCrypto.decodeBase64(vec.key_wrap.nonce_b64)
        let epochKeyRaw = try SnapBeamCrypto.decodeBase64(vec.key_wrap.epoch_key_b64)

        let sharedSender = try SnapBeamCrypto.ecdhSharedSecret(privateKeyRaw: ephPrivRaw, peerPublicKeyRaw: bobKxPubRaw)
        XCTAssertEqual(sharedSender.base64EncodedString(), vec.key_wrap.shared_secret_b64)

        let sharedReceiver = try SnapBeamCrypto.ecdhSharedSecret(privateKeyRaw: bobKxPrivRaw, peerPublicKeyRaw: ephPubRaw)
        XCTAssertEqual(sharedReceiver, sharedSender)

        let wrapKey = SnapBeamCrypto.deriveWrapKey(
            sharedSecret: sharedSender,
            vaultId: vec.vault_id,
            epoch: vec.key_wrap.epoch,
            targetDeviceId: vec.key_wrap.target_device_id
        )
        XCTAssertEqual(wrapKey.base64EncodedString(), vec.key_wrap.wrap_key_b64)

        let aad = SnapBeamCrypto.keyWrapAAD(
            vaultId: vec.vault_id,
            epoch: vec.key_wrap.epoch,
            senderDeviceId: vec.key_wrap.sender_device_id,
            targetDeviceId: vec.key_wrap.target_device_id
        )
        XCTAssertEqual(String(data: aad, encoding: .utf8), vec.key_wrap.aad)

        // Unwrap reference vector from Go directly
        let referenceWrap = KeyWrap(
            vaultId: vec.vault_id,
            epoch: vec.key_wrap.epoch,
            senderDeviceId: vec.key_wrap.sender_device_id,
            targetDeviceId: vec.key_wrap.target_device_id,
            ephPub: vec.key_wrap.eph_pub_b64,
            nonce: vec.key_wrap.nonce_b64,
            ciphertext: vec.key_wrap.ciphertext_b64,
            signature: vec.key_wrap.signature_b64
        )
        let refSigCanonical = SnapBeamCrypto.keyWrapSigCanonical(
            vaultId: referenceWrap.vaultId,
            epoch: referenceWrap.epoch,
            senderDeviceId: referenceWrap.senderDeviceId,
            targetDeviceId: referenceWrap.targetDeviceId,
            ephPubB64: referenceWrap.ephPub,
            nonceB64: referenceWrap.nonce,
            ciphertextB64: referenceWrap.ciphertext
        )
        XCTAssertEqual(refSigCanonical, vec.key_wrap.sig_canonical)
        XCTAssertEqual(
            try SnapBeamCrypto.unwrapEpochKey(
                referenceWrap,
                recipientKxPrivB64: vec.bob.kx_priv_b64,
                senderSignPubB64: vec.alice.sign_pub_b64
            ),
            epochKeyRaw
        )

        // Wrap with CryptoKit (deterministic eph_priv & nonce -> exact ciphertext match)
        let wrapped = try SnapBeamCrypto.wrapEpochKey(
            epochKey: epochKeyRaw,
            vaultId: vec.vault_id,
            epoch: vec.key_wrap.epoch,
            senderIdentity: vec.alice.identity,
            targetDeviceId: vec.key_wrap.target_device_id,
            targetKxPubB64: vec.bob.kx_pub_b64,
            ephemeralPrivateKeyRaw: ephPrivRaw,
            nonce: nonceRaw
        )
        XCTAssertEqual(wrapped.ephPub, vec.key_wrap.eph_pub_b64)
        XCTAssertEqual(wrapped.ciphertext, vec.key_wrap.ciphertext_b64)

        let unwrapped = try SnapBeamCrypto.unwrapEpochKey(
            wrapped,
            recipientKxPrivB64: vec.bob.kx_priv_b64,
            senderSignPubB64: vec.alice.sign_pub_b64
        )
        XCTAssertEqual(unwrapped, epochKeyRaw)
    }

    func testItemEncryptionVectorAndRoundtrip() throws {
        let vec = try loadVectors()
        let iv = vec.item_encryption
        let epochKey = try SnapBeamCrypto.decodeBase64(vec.key_wrap.epoch_key_b64)
        let nonce = try SnapBeamCrypto.decodeBase64(iv.nonce_b64)
        let rawContent = try SnapBeamCrypto.decodeBase64(iv.raw_content_b64)

        let itemKey = try SnapBeamCrypto.deriveItemKey(
            epochKey: epochKey,
            vaultId: vec.vault_id,
            itemId: iv.item_id
        )
        XCTAssertEqual(itemKey.base64EncodedString(), iv.item_key_b64)

        let expectedMeta = ItemMeta(
            mime: "text/plain; charset=utf-8",
            filename: "",
            originApp: "com.apple.Terminal",
            contentSha256: SnapBeamCrypto.sha256Hex(rawContent),
            route: .clipboard,
            burnAfterRead: iv.burn_after_read
        )
        let decodedVectorMeta = try JSONDecoder().decode(ItemMeta.self, from: Data(iv.meta_json.utf8))
        XCTAssertEqual(decodedVectorMeta, expectedMeta)

        // Exact frame & ciphertext match when using exact meta_json bytes
        let vectorFrame = SnapBeamCrypto.encodePlaintextFrame(
            metaJSONData: Data(iv.meta_json.utf8),
            rawContent: rawContent
        )
        XCTAssertEqual(vectorFrame.base64EncodedString(), iv.plaintext_frame_b64)

        let kind = try XCTUnwrap(ItemKind(rawValue: iv.kind))
        let aad = SnapBeamCrypto.itemAAD(
            vaultId: vec.vault_id,
            itemId: iv.item_id,
            senderDeviceId: iv.sender_device_id,
            epoch: iv.epoch,
            kind: kind
        )
        XCTAssertEqual(String(data: aad, encoding: .utf8), iv.aad)

        let exactCiphertext = try SnapBeamCrypto.aesGCMEncrypt(
            key: itemKey,
            nonce: nonce,
            plaintext: vectorFrame,
            aad: aad
        )
        XCTAssertEqual(exactCiphertext.base64EncodedString(), iv.ciphertext_b64)
        XCTAssertEqual(SnapBeamCrypto.sha256Hex(exactCiphertext), iv.ciphertext_sha256_hex)

        let refItem = SyncItem(
            itemId: iv.item_id,
            vaultId: vec.vault_id,
            senderDeviceId: iv.sender_device_id,
            epoch: iv.epoch,
            kind: kind,
            blobId: iv.blob_id,
            blobSize: 0,
            inlinePayload: iv.ciphertext_b64,
            nonce: iv.nonce_b64,
            ciphertextSha256: iv.ciphertext_sha256_hex,
            expiresAt: iv.expires_at,
            burnAfterRead: iv.burn_after_read,
            signature: iv.signature_b64
        )
        let refSigCanonical = SnapBeamCrypto.itemSigCanonical(
            vaultId: refItem.vaultId,
            itemId: refItem.itemId,
            senderDeviceId: refItem.senderDeviceId,
            epoch: refItem.epoch,
            kind: refItem.kind,
            blobId: refItem.blobId,
            nonceB64: refItem.nonce,
            ciphertextSha256Hex: refItem.ciphertextSha256,
            expiresAt: refItem.expiresAt,
            burnAfterRead: refItem.burnAfterRead
        )
        XCTAssertEqual(refSigCanonical, iv.sig_canonical)

        let refDecrypted = try SnapBeamCrypto.verifyAndDecryptSyncItem(
            refItem,
            ciphertext: exactCiphertext,
            epochKey: epochKey,
            senderSignPubB64: vec.alice.sign_pub_b64
        )
        XCTAssertEqual(refDecrypted.rawContent, rawContent)
        XCTAssertEqual(refDecrypted.meta, expectedMeta)

        // Full Swift encrypt + sign + verify + decrypt roundtrip
        let bundle = try SnapBeamCrypto.encryptAndSignSyncItem(
            itemId: iv.item_id,
            vaultId: vec.vault_id,
            senderIdentity: vec.alice.identity,
            epoch: iv.epoch,
            epochKey: epochKey,
            kind: kind,
            rawContent: rawContent,
            mime: "text/plain; charset=utf-8",
            filename: "",
            originApp: "com.apple.Terminal",
            route: .clipboard,
            burnAfterRead: iv.burn_after_read,
            expiresAt: iv.expires_at,
            nonce: nonce
        )
        let roundtripDecrypted = try SnapBeamCrypto.verifyAndDecryptSyncItem(
            bundle.item,
            ciphertext: bundle.ciphertext,
            epochKey: epochKey,
            senderSignPubB64: vec.alice.sign_pub_b64
        )
        XCTAssertEqual(roundtripDecrypted.rawContent, rawContent)
        XCTAssertEqual(roundtripDecrypted.meta, expectedMeta)
    }

    func testRevokeVector() throws {
        let vec = try loadVectors()
        let canonical = SnapBeamCrypto.revokeCanonical(
            vaultId: vec.vault_id,
            targetDeviceId: vec.revoke.target_device_id,
            newEpoch: vec.revoke.new_epoch,
            issuerDeviceId: vec.revoke.issuer_device_id,
            issuedAt: vec.revoke.issued_at
        )
        XCTAssertEqual(canonical, vec.revoke.canonical)

        let referenceStmt = RevokeStatement(
            vaultId: vec.vault_id,
            targetDeviceId: vec.revoke.target_device_id,
            newEpoch: vec.revoke.new_epoch,
            issuerDeviceId: vec.revoke.issuer_device_id,
            issuedAt: vec.revoke.issued_at,
            signature: vec.revoke.signature_b64
        )
        XCTAssertTrue(SnapBeamCrypto.verifyRevokeStatement(referenceStmt, issuerSignPubB64: vec.alice.sign_pub_b64))

        let signedStmt = try SnapBeamCrypto.signRevokeStatement(
            vaultId: vec.vault_id,
            targetDeviceId: vec.revoke.target_device_id,
            newEpoch: vec.revoke.new_epoch,
            issuerIdentity: vec.alice.identity,
            issuedAt: vec.revoke.issued_at
        )
        XCTAssertTrue(SnapBeamCrypto.verifyRevokeStatement(signedStmt, issuerSignPubB64: vec.alice.sign_pub_b64))
    }
}
