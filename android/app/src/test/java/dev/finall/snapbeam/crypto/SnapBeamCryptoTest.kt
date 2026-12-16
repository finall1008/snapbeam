package dev.finall.snapbeam.crypto

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets

class SnapBeamCryptoTest {

    private fun loadVectors(): JSONObject {
        val candidates = listOf(
            File("../../../docs/crypto_test_vectors.json"),
            File("../../docs/crypto_test_vectors.json"),
            File("../docs/crypto_test_vectors.json"),
            File("docs/crypto_test_vectors.json"),
        )
        val file = candidates.firstOrNull { it.isFile }
            ?: error("Cannot locate docs/crypto_test_vectors.json from ${File(".").absolutePath}")
        return JSONObject(file.readText(StandardCharsets.UTF_8))
    }

    @Test
    fun testGoldenVectors_keysAndAuth() {
        val vectors = loadVectors()
        val alice = vectors.getJSONObject("alice")
        val aliceSignPriv = SnapBeamCrypto.b64Decode(alice.getString("sign_priv_b64"))
        val aliceSignPub = SnapBeamCrypto.b64Decode(alice.getString("sign_pub_b64"))
        val aliceKxPriv = SnapBeamCrypto.b64Decode(alice.getString("kx_priv_b64"))
        val aliceKxPub = SnapBeamCrypto.b64Decode(alice.getString("kx_pub_b64"))

        assertEquals(32, aliceSignPriv.size)
        assertEquals(32, aliceSignPub.size)
        assertEquals(32, aliceKxPriv.size)
        assertEquals(32, aliceKxPub.size)
        assertTrue(SnapBeamCrypto.ed25519PublicKeyFromRaw(aliceSignPub).encoded.size == 44)
        assertTrue(SnapBeamCrypto.x25519PublicKeyFromRaw(aliceKxPub).encoded.size == 44)

        val auth = vectors.getJSONObject("auth")
        val bodyBytes = SnapBeamCrypto.b64Decode(auth.getString("body_b64"))
        assertEquals(auth.getString("body_sha256_hex"), SnapBeamCrypto.sha256Hex(bodyBytes))
        assertEquals(SnapBeamCrypto.EMPTY_SHA256_HEX, SnapBeamCrypto.sha256Hex(ByteArray(0)))

        val canonical = SnapBeamCrypto.authCanonical(
            method = auth.getString("method"),
            pathWithQueryOrWsPath = auth.getString("path"),
            bodySha256Hex = auth.getString("body_sha256_hex"),
            timestampMs = auth.getLong("timestamp_ms"),
            nonce = auth.getString("nonce"),
        )
        assertEquals(auth.getString("canonical"), canonical)

        val sig = SnapBeamCrypto.signAuth(
            signPrivRaw32 = aliceSignPriv,
            method = auth.getString("method"),
            pathWithQueryOrWsPath = auth.getString("path"),
            bodyBytes = bodyBytes,
            timestampMs = auth.getLong("timestamp_ms"),
            nonce = auth.getString("nonce"),
        )
        assertEquals(auth.getString("signature_b64"), sig)
        assertTrue(SnapBeamCrypto.ed25519VerifyUtf8(alice.getString("sign_pub_b64"), canonical, sig))
        assertFalse(SnapBeamCrypto.ed25519VerifyUtf8(alice.getString("sign_pub_b64"), "$canonical!", sig))
    }

    @Test
    fun testGoldenVectors_deviceCertAndSas() {
        val vectors = loadVectors()
        val alice = vectors.getJSONObject("alice")
        val bob = vectors.getJSONObject("bob")
        val certVec = vectors.getJSONObject("device_cert")
        val aliceSignPriv = SnapBeamCrypto.b64Decode(alice.getString("sign_priv_b64"))

        val canonical = SnapBeamCrypto.deviceCertCanonical(
            vaultId = certVec.getString("vault_id"),
            deviceId = certVec.getString("device_id"),
            platform = certVec.getString("platform"),
            signPubB64 = bob.getString("sign_pub_b64"),
            kxPubB64 = bob.getString("kx_pub_b64"),
            issuerDeviceId = certVec.getString("issuer_device_id"),
            issuedAt = certVec.getLong("issued_at"),
        )
        assertEquals(certVec.getString("canonical"), canonical)

        val cert = SnapBeamCrypto.signDeviceCert(
            issuerSignPrivRaw32 = aliceSignPriv,
            vaultId = certVec.getString("vault_id"),
            deviceId = certVec.getString("device_id"),
            platform = certVec.getString("platform"),
            signPubB64 = bob.getString("sign_pub_b64"),
            kxPubB64 = bob.getString("kx_pub_b64"),
            issuerDeviceId = certVec.getString("issuer_device_id"),
            issuedAt = certVec.getLong("issued_at"),
        )
        assertEquals(certVec.getString("signature_b64"), cert.signature)
        assertTrue(SnapBeamCrypto.verifyDeviceCert(cert, alice.getString("sign_pub_b64")))

        val sasVec = vectors.getJSONObject("sas")
        val sasInput = SnapBeamCrypto.sasInput(
            vaultId = vectors.getString("vault_id"),
            deviceId = bob.getString("device_id"),
            signPubB64 = bob.getString("sign_pub_b64"),
            kxPubB64 = bob.getString("kx_pub_b64"),
        )
        assertEquals(sasVec.getString("input"), sasInput)
        val sasCode = SnapBeamCrypto.computeSasCode(
            vaultId = vectors.getString("vault_id"),
            deviceId = bob.getString("device_id"),
            signPubB64 = bob.getString("sign_pub_b64"),
            kxPubB64 = bob.getString("kx_pub_b64"),
        )
        assertEquals(sasVec.getString("sas_code"), sasCode)
    }

    @Test
    fun testGoldenVectors_keyWrap() {
        val vectors = loadVectors()
        val vaultId = vectors.getString("vault_id")
        val alice = vectors.getJSONObject("alice")
        val bob = vectors.getJSONObject("bob")
        val kwVec = vectors.getJSONObject("key_wrap")

        val ephPriv = SnapBeamCrypto.b64Decode(kwVec.getString("eph_priv_b64"))
        val ephPub = SnapBeamCrypto.b64Decode(kwVec.getString("eph_pub_b64"))
        val bobKxPub = SnapBeamCrypto.b64Decode(bob.getString("kx_pub_b64"))
        val bobKxPriv = SnapBeamCrypto.b64Decode(bob.getString("kx_priv_b64"))

        val shared = SnapBeamCrypto.x25519SharedSecret(ephPriv, bobKxPub)
        assertEquals(kwVec.getString("shared_secret_b64"), SnapBeamCrypto.b64Encode(shared))

        val sharedReverse = SnapBeamCrypto.x25519SharedSecret(bobKxPriv, ephPub)
        assertArrayEquals(shared, sharedReverse)

        val epoch = kwVec.getInt("epoch")
        val wrapKey = SnapBeamCrypto.hkdfSha256(
            ikm = shared,
            salt = "snapbeam-keywrap-salt-v1".toByteArray(StandardCharsets.UTF_8),
            info = SnapBeamCrypto.keyWrapInfo(vaultId, epoch, kwVec.getString("target_device_id")),
            outputLength = 32,
        )
        assertEquals(kwVec.getString("wrap_key_b64"), SnapBeamCrypto.b64Encode(wrapKey))

        val aad = SnapBeamCrypto.keyWrapAad(
            vaultId = vaultId,
            epoch = epoch,
            senderDeviceId = kwVec.getString("sender_device_id"),
            targetDeviceId = kwVec.getString("target_device_id"),
        )
        assertEquals(kwVec.getString("aad"), String(aad, StandardCharsets.UTF_8))

        val epochKey = SnapBeamCrypto.b64Decode(kwVec.getString("epoch_key_b64"))
        val nonce = SnapBeamCrypto.b64Decode(kwVec.getString("nonce_b64"))
        val wrapped = SnapBeamCrypto.wrapEpochKey(
            epochKey32 = epochKey,
            vaultId = vaultId,
            epoch = epoch,
            senderDeviceId = kwVec.getString("sender_device_id"),
            senderSignPrivRaw32 = SnapBeamCrypto.b64Decode(alice.getString("sign_priv_b64")),
            targetDeviceId = kwVec.getString("target_device_id"),
            targetKxPubRaw32 = bobKxPub,
            ephemeralKeyPair = RawKeyPair(publicKey = ephPub, privateKey = ephPriv),
            nonce12 = nonce,
        )
        assertEquals(kwVec.getString("ciphertext_b64"), wrapped.ciphertext)
        assertEquals(kwVec.getString("signature_b64"), wrapped.signature)

        val unwrapped = SnapBeamCrypto.unwrapEpochKey(
            wrap = wrapped,
            myKxPrivRaw32 = bobKxPriv,
            senderSignPubB64 = alice.getString("sign_pub_b64"),
        )
        assertArrayEquals(epochKey, unwrapped)
    }

    @Test
    fun testGoldenVectors_itemEncryptionAndRevoke() {
        val vectors = loadVectors()
        val vaultId = vectors.getString("vault_id")
        val alice = vectors.getJSONObject("alice")
        val kwVec = vectors.getJSONObject("key_wrap")
        val itemVec = vectors.getJSONObject("item_encryption")

        val epochKey = SnapBeamCrypto.b64Decode(kwVec.getString("epoch_key_b64"))
        val itemId = itemVec.getString("item_id")
        val itemKey = SnapBeamCrypto.deriveItemKey(epochKey, vaultId, itemId)
        assertEquals(itemVec.getString("item_key_b64"), SnapBeamCrypto.b64Encode(itemKey))

        val meta = ItemMeta.fromJson(itemVec.getString("meta_json"))
        assertEquals(itemVec.getString("meta_json"), meta.toCanonicalJson())

        val rawContent = SnapBeamCrypto.b64Decode(itemVec.getString("raw_content_b64"))
        val frame = SnapBeamCrypto.encodePlaintextFrame(meta, rawContent)
        assertEquals(itemVec.getString("plaintext_frame_b64"), SnapBeamCrypto.b64Encode(frame))

        val aad = SnapBeamCrypto.itemAad(
            vaultId = vaultId,
            itemId = itemId,
            senderDeviceId = itemVec.getString("sender_device_id"),
            epoch = itemVec.getInt("epoch"),
            kind = itemVec.getString("kind"),
        )
        assertEquals(itemVec.getString("aad"), String(aad, StandardCharsets.UTF_8))

        val bundle = SnapBeamCrypto.encryptItem(
            epochKey32 = epochKey,
            vaultId = vaultId,
            itemId = itemId,
            senderDeviceId = itemVec.getString("sender_device_id"),
            senderSignPrivRaw32 = SnapBeamCrypto.b64Decode(alice.getString("sign_priv_b64")),
            epoch = itemVec.getInt("epoch"),
            kind = itemVec.getString("kind"),
            meta = meta,
            rawContent = rawContent,
            expiresAt = itemVec.getLong("expires_at"),
            nonce12 = SnapBeamCrypto.b64Decode(itemVec.getString("nonce_b64")),
        )
        assertEquals(itemVec.getString("ciphertext_b64"), bundle.inlinePayload)
        assertEquals(itemVec.getString("ciphertext_sha256_hex"), bundle.ciphertextSha256Hex)
        assertEquals(itemVec.getString("signature_b64"), bundle.signatureB64)

        val canonicalSig = SnapBeamCrypto.itemSigCanonical(
            vaultId = vaultId,
            itemId = itemId,
            senderDeviceId = itemVec.getString("sender_device_id"),
            epoch = itemVec.getInt("epoch"),
            kind = itemVec.getString("kind"),
            blobId = itemVec.getString("blob_id"),
            nonceB64 = itemVec.getString("nonce_b64"),
            ciphertextSha256Hex = itemVec.getString("ciphertext_sha256_hex"),
            expiresAt = itemVec.getLong("expires_at"),
            burnAfterRead = itemVec.getBoolean("burn_after_read"),
        )
        assertEquals(itemVec.getString("sig_canonical"), canonicalSig)

        val decrypted = SnapBeamCrypto.decryptItem(
            epochKey32 = epochKey,
            vaultId = vaultId,
            itemId = itemId,
            senderDeviceId = itemVec.getString("sender_device_id"),
            senderSignPubB64 = alice.getString("sign_pub_b64"),
            epoch = itemVec.getInt("epoch"),
            kind = itemVec.getString("kind"),
            blobId = bundle.blobId,
            nonceB64 = bundle.nonceB64,
            ciphertextBytes = bundle.ciphertextBytes,
            ciphertextSha256Hex = bundle.ciphertextSha256Hex,
            expiresAt = bundle.expiresAt,
            burnAfterRead = bundle.burnAfterRead,
            signatureB64 = bundle.signatureB64,
        )
        assertArrayEquals(rawContent, decrypted.rawContent)
        assertEquals("Hello SnapBeam E2EE 跨端同步测试 🚀", String(decrypted.rawContent, StandardCharsets.UTF_8))

        val revokeVec = vectors.getJSONObject("revoke")
        val revokeCanonical = SnapBeamCrypto.revokeCanonical(
            vaultId = vaultId,
            targetDeviceId = revokeVec.getString("target_device_id"),
            newEpoch = revokeVec.getInt("new_epoch"),
            issuerDeviceId = revokeVec.getString("issuer_device_id"),
            issuedAt = revokeVec.getLong("issued_at"),
        )
        assertEquals(revokeVec.getString("canonical"), revokeCanonical)
        val revokePayload = SnapBeamCrypto.signRevoke(
            issuerSignPrivRaw32 = SnapBeamCrypto.b64Decode(alice.getString("sign_priv_b64")),
            vaultId = vaultId,
            targetDeviceId = revokeVec.getString("target_device_id"),
            newEpoch = revokeVec.getInt("new_epoch"),
            issuerDeviceId = revokeVec.getString("issuer_device_id"),
            issuedAt = revokeVec.getLong("issued_at"),
        )
        assertEquals(revokeVec.getString("signature_b64"), revokePayload.signature)
    }

    @Test
    fun testFreshKeysAndLargeBlobFrameRoundTrip() {
        val edAlice = SnapBeamCrypto.generateEd25519KeyPair()
        val kxBob = SnapBeamCrypto.generateX25519KeyPair()
        val edBob = SnapBeamCrypto.generateEd25519KeyPair()

        val vaultId = "11111111-1111-4111-8111-111111111111"
        val epochKey = SnapBeamCrypto.randomBytes(32)
        val wrap = SnapBeamCrypto.wrapEpochKey(
            epochKey32 = epochKey,
            vaultId = vaultId,
            epoch = 3,
            senderDeviceId = "alice-dev",
            senderSignPrivRaw32 = edAlice.privateKey,
            targetDeviceId = "bob-dev",
            targetKxPubRaw32 = kxBob.publicKey,
        )
        val unwrapped = SnapBeamCrypto.unwrapEpochKey(
            wrap = wrap,
            myKxPrivRaw32 = kxBob.privateKey,
            senderSignPubB64 = edAlice.publicKeyB64,
        )
        assertArrayEquals(epochKey, unwrapped)

        val largeImage = ByteArray(120_000) { (it * 31).toByte() }
        val meta = ItemMeta(
            mime = "image/png",
            filename = "screenshot.png",
            originApp = "com.android.systemui",
            contentSha256 = SnapBeamCrypto.sha256Hex(largeImage),
            route = "inbox",
            burnAfterRead = true,
        )
        val bundle = SnapBeamCrypto.encryptItem(
            epochKey32 = unwrapped,
            vaultId = vaultId,
            itemId = "item-large-1",
            senderDeviceId = "bob-dev",
            senderSignPrivRaw32 = edBob.privateKey,
            epoch = 3,
            kind = "image",
            meta = meta,
            rawContent = largeImage,
            expiresAt = 1797500400000L,
            blobIdIfLarge = "blob-123",
        )
        assertEquals("", bundle.inlinePayload)
        assertEquals("blob-123", bundle.blobId)
        assertTrue(bundle.blobSize > SnapBeamCrypto.INLINE_PAYLOAD_LIMIT_BYTES)

        val decoded = SnapBeamCrypto.decryptItem(
            epochKey32 = epochKey,
            vaultId = vaultId,
            itemId = "item-large-1",
            senderDeviceId = "bob-dev",
            senderSignPubB64 = edBob.publicKeyB64,
            epoch = 3,
            kind = "image",
            blobId = bundle.blobId,
            nonceB64 = bundle.nonceB64,
            ciphertextBytes = bundle.ciphertextBytes,
            ciphertextSha256Hex = bundle.ciphertextSha256Hex,
            expiresAt = bundle.expiresAt,
            burnAfterRead = bundle.burnAfterRead,
            signatureB64 = bundle.signatureB64,
        )
        assertEquals("image/png", decoded.meta.mime)
        assertEquals("screenshot.png", decoded.meta.filename)
        assertTrue(decoded.meta.burnAfterRead)
        assertArrayEquals(largeImage, decoded.rawContent)
    }
}
