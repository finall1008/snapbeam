package dev.finall.snapbeam.crypto

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.NamedParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class RawKeyPair(
    val publicKey: ByteArray,
    val privateKey: ByteArray,
) {
    val publicKeyB64: String get() = SnapBeamCrypto.b64Encode(publicKey)
    val privateKeyB64: String get() = SnapBeamCrypto.b64Encode(privateKey)
}

data class DeviceCertPayload(
    val vaultId: String,
    val deviceId: String,
    val platform: String,
    val signPubB64: String,
    val kxPubB64: String,
    val issuerDeviceId: String,
    val issuedAt: Long,
    val signature: String,
)

data class KeyWrapPayload(
    val vaultId: String,
    val epoch: Int,
    val senderDeviceId: String,
    val targetDeviceId: String,
    val ephPub: String,
    val nonce: String,
    val ciphertext: String,
    val signature: String,
)

data class ItemMeta(
    val mime: String,
    val filename: String = "",
    val originApp: String = "",
    val contentSha256: String,
    val route: String = "clipboard",
    val burnAfterRead: Boolean = false,
) {
    fun toCanonicalJson(): String {
        return buildString {
            append("{\"mime\":")
            appendJsonString(mime)
            append(",\"filename\":")
            appendJsonString(filename)
            append(",\"origin_app\":")
            appendJsonString(originApp)
            append(",\"content_sha256\":")
            appendJsonString(contentSha256)
            append(",\"route\":")
            appendJsonString(route)
            append(",\"burn_after_read\":")
            append(if (burnAfterRead) "true" else "false")
            append('}')
        }
    }

    companion object {
        fun fromJson(json: String): ItemMeta {
            val obj = JSONObject(json)
            return ItemMeta(
                mime = obj.optString("mime", "application/octet-stream"),
                filename = obj.optString("filename", ""),
                originApp = obj.optString("origin_app", ""),
                contentSha256 = obj.optString("content_sha256", ""),
                route = obj.optString("route", "clipboard"),
                burnAfterRead = obj.optBoolean("burn_after_read", false),
            )
        }
    }
}

data class EncryptedItemBundle(
    val itemId: String,
    val vaultId: String,
    val senderDeviceId: String,
    val epoch: Int,
    val kind: String,
    val blobId: String,
    val blobSize: Long,
    val inlinePayload: String,
    val ciphertextBytes: ByteArray,
    val nonceB64: String,
    val ciphertextSha256Hex: String,
    val expiresAt: Long,
    val burnAfterRead: Boolean,
    val signatureB64: String,
)

data class DecryptedItem(
    val meta: ItemMeta,
    val rawContent: ByteArray,
)

data class RevokePayload(
    val vaultId: String,
    val targetDeviceId: String,
    val newEpoch: Int,
    val issuerDeviceId: String,
    val issuedAt: Long,
    val signature: String,
)

object SnapBeamCrypto {

    const val INLINE_PAYLOAD_LIMIT_BYTES = 65536
    const val EMPTY_SHA256_HEX = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    private val ED25519_X509_PREFIX = hexToBytes("302a300506032b6570032100")
    private val ED25519_PKCS8_PREFIX = hexToBytes("302e020100300506032b657004220420")
    private val X25519_X509_PREFIX = hexToBytes("302a300506032b656e032100")
    private val X25519_PKCS8_PREFIX = hexToBytes("302e020100300506032b656e04220420")

    private val ED25519_OID = hexToBytes("06032b6570")
    private val X25519_OID = hexToBytes("06032b656e")

    private val KEYWRAP_SALT = "snapbeam-keywrap-salt-v1".toByteArray(StandardCharsets.UTF_8)
    private val ITEM_SALT = "snapbeam-item-salt-v1".toByteArray(StandardCharsets.UTF_8)

    private val secureRandom = SecureRandom()

    fun randomBytes(size: Int): ByteArray {
        val out = ByteArray(size)
        secureRandom.nextBytes(out)
        return out
    }

    fun b64Encode(data: ByteArray): String = Base64.getEncoder().encodeToString(data)

    fun b64Decode(text: String): ByteArray = Base64.getDecoder().decode(text.trim())

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    fun sha256Hex(data: ByteArray): String = bytesToHex(sha256(data))

    fun bytesToHex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append(HEX_CHARS[v ushr 4])
            sb.append(HEX_CHARS[v and 0x0F])
        }
        return sb.toString()
    }

    fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "Invalid hex length" }
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    // --- Key generation & RFC 8410 DER <-> Raw 32B ---

    fun generateEd25519KeyPair(): RawKeyPair {
        val kpg = runCatching {
            KeyPairGenerator.getInstance("Ed25519")
        }.getOrElse {
            KeyPairGenerator.getInstance("EdDSA").apply {
                initialize(NamedParameterSpec.ED25519)
            }
        }
        val kp = kpg.generateKeyPair()
        val pubRaw = extractRaw32FromX509(kp.public.encoded, ED25519_X509_PREFIX)
        val privRaw = extractRaw32FromPkcs8(kp.private.encoded, ED25519_PKCS8_PREFIX, ED25519_OID)
        return RawKeyPair(publicKey = pubRaw, privateKey = privRaw)
    }

    fun generateX25519KeyPair(): RawKeyPair {
        val kpg = runCatching {
            KeyPairGenerator.getInstance("X25519")
        }.getOrElse {
            KeyPairGenerator.getInstance("XDH").apply {
                initialize(NamedParameterSpec.X25519)
            }
        }
        val kp = kpg.generateKeyPair()
        val pubRaw = extractRaw32FromX509(kp.public.encoded, X25519_X509_PREFIX)
        val privRaw = extractRaw32FromPkcs8(kp.private.encoded, X25519_PKCS8_PREFIX, X25519_OID)
        return RawKeyPair(publicKey = pubRaw, privateKey = privRaw)
    }

    fun ed25519PublicKeyFromRaw(raw32: ByteArray): PublicKey {
        require(raw32.size == 32) { "Ed25519 public key must be 32 bytes, got ${raw32.size}" }
        val der = ED25519_X509_PREFIX + raw32
        val kf = runCatching { KeyFactory.getInstance("Ed25519") }
            .getOrElse { KeyFactory.getInstance("EdDSA") }
        return kf.generatePublic(X509EncodedKeySpec(der))
    }

    fun ed25519PrivateKeyFromRaw(raw32: ByteArray): PrivateKey {
        require(raw32.size == 32) { "Ed25519 private key must be 32 bytes, got ${raw32.size}" }
        val der = ED25519_PKCS8_PREFIX + raw32
        val kf = runCatching { KeyFactory.getInstance("Ed25519") }
            .getOrElse { KeyFactory.getInstance("EdDSA") }
        return kf.generatePrivate(PKCS8EncodedKeySpec(der))
    }

    fun x25519PublicKeyFromRaw(raw32: ByteArray): PublicKey {
        require(raw32.size == 32) { "X25519 public key must be 32 bytes, got ${raw32.size}" }
        val der = X25519_X509_PREFIX + raw32
        val kf = runCatching { KeyFactory.getInstance("X25519") }
            .getOrElse { KeyFactory.getInstance("XDH") }
        return kf.generatePublic(X509EncodedKeySpec(der))
    }

    fun x25519PrivateKeyFromRaw(raw32: ByteArray): PrivateKey {
        require(raw32.size == 32) { "X25519 private key must be 32 bytes, got ${raw32.size}" }
        val der = X25519_PKCS8_PREFIX + raw32
        val kf = runCatching { KeyFactory.getInstance("X25519") }
            .getOrElse { KeyFactory.getInstance("XDH") }
        return kf.generatePrivate(PKCS8EncodedKeySpec(der))
    }

    private fun extractRaw32FromX509(der: ByteArray, prefix: ByteArray): ByteArray {
        if (der.size == prefix.size + 32 && startsWith(der, prefix)) {
            return der.copyOfRange(prefix.size, der.size)
        }
        require(der.size >= 32) { "Unexpected X.509 DER length: ${der.size}" }
        return der.copyOfRange(der.size - 32, der.size)
    }

    private fun extractRaw32FromPkcs8(der: ByteArray, prefix: ByteArray, oid: ByteArray): ByteArray {
        if (der.size == prefix.size + 32 && startsWith(der, prefix)) {
            return der.copyOfRange(prefix.size, der.size)
        }
        val oidIdx = indexOfSubarray(der, oid)
        require(oidIdx >= 0) { "PKCS#8 DER missing expected OID" }
        val marker = byteArrayOf(0x04, 0x22, 0x04, 0x20)
        val keyIdx = indexOfSubarray(der, marker, oidIdx + oid.size)
        require(keyIdx >= 0 && keyIdx + marker.size + 32 <= der.size) {
            "PKCS#8 DER missing 32-byte key octet string"
        }
        return der.copyOfRange(keyIdx + marker.size, keyIdx + marker.size + 32)
    }

    // --- Ed25519 / X25519 / HKDF / AES-GCM ---

    fun ed25519Sign(signPrivRaw32: ByteArray, message: ByteArray): ByteArray {
        val priv = ed25519PrivateKeyFromRaw(signPrivRaw32)
        val sig = runCatching { Signature.getInstance("Ed25519") }
            .getOrElse { Signature.getInstance("EdDSA") }
        sig.initSign(priv)
        sig.update(message)
        return sig.sign()
    }

    fun ed25519SignUtf8(signPrivRaw32: ByteArray, canonical: String): String {
        return b64Encode(ed25519Sign(signPrivRaw32, canonical.toByteArray(StandardCharsets.UTF_8)))
    }

    fun ed25519Verify(signPubRaw32: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (signPubRaw32.size != 32 || signature.size != 64) return false
        return runCatching {
            val pub = ed25519PublicKeyFromRaw(signPubRaw32)
            val sig = runCatching { Signature.getInstance("Ed25519") }
                .getOrElse { Signature.getInstance("EdDSA") }
            sig.initVerify(pub)
            sig.update(message)
            sig.verify(signature)
        }.getOrDefault(false)
    }

    fun ed25519VerifyUtf8(signPubB64: String, canonical: String, signatureB64: String): Boolean {
        val pub = runCatching { b64Decode(signPubB64) }.getOrNull() ?: return false
        val sig = runCatching { b64Decode(signatureB64) }.getOrNull() ?: return false
        return ed25519Verify(pub, canonical.toByteArray(StandardCharsets.UTF_8), sig)
    }

    fun x25519SharedSecret(myPrivRaw32: ByteArray, peerPubRaw32: ByteArray): ByteArray {
        val priv = x25519PrivateKeyFromRaw(myPrivRaw32)
        val pub = x25519PublicKeyFromRaw(peerPubRaw32)
        val ka = runCatching { KeyAgreement.getInstance("X25519") }
            .getOrElse { KeyAgreement.getInstance("XDH") }
        ka.init(priv)
        ka.doPhase(pub, true)
        val secret = ka.generateSecret()
        require(secret.size == 32) { "X25519 shared secret must be 32 bytes" }
        var nonZero = 0
        for (b in secret) nonZero = nonZero or (b.toInt() and 0xFF)
        require(nonZero != 0) { "Rejecting all-zero X25519 shared secret" }
        return secret
    }

    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, outputLength: Int = 32): ByteArray {
        require(outputLength in 1..(255 * 32)) { "Invalid HKDF outputLength: $outputLength" }
        val effectiveSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val prk = hmacSha256(effectiveSalt, ikm)
        val result = ByteArrayOutputStream(outputLength)
        var t = ByteArray(0)
        var counter = 1
        while (result.size() < outputLength) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            result.write(t)
            counter++
        }
        return result.toByteArray().copyOf(outputLength)
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    fun aes256GcmEncrypt(
        key32: ByteArray,
        nonce12: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray = ByteArray(0),
    ): ByteArray {
        require(key32.size == 32) { "AES-256-GCM key must be 32 bytes" }
        require(nonce12.size == 12) { "AES-256-GCM nonce must be 12 bytes" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key32, "AES"), GCMParameterSpec(128, nonce12))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    fun aes256GcmDecrypt(
        key32: ByteArray,
        nonce12: ByteArray,
        ciphertextWithTag: ByteArray,
        aad: ByteArray = ByteArray(0),
    ): ByteArray {
        require(key32.size == 32) { "AES-256-GCM key must be 32 bytes" }
        require(nonce12.size == 12) { "AES-256-GCM nonce must be 12 bytes" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key32, "AES"), GCMParameterSpec(128, nonce12))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(ciphertextWithTag)
    }

    // --- 3.1 HTTP / WS Auth ---

    fun authCanonical(
        method: String,
        pathWithQueryOrWsPath: String,
        bodySha256Hex: String,
        timestampMs: Long,
        nonce: String,
    ): String {
        return listOf(
            "snapbeam-auth-v1",
            method.uppercase(Locale.US),
            pathWithQueryOrWsPath,
            bodySha256Hex,
            timestampMs.toString(),
            nonce,
        ).joinToString("\n")
    }

    fun signAuth(
        signPrivRaw32: ByteArray,
        method: String,
        pathWithQueryOrWsPath: String,
        bodyBytes: ByteArray?,
        timestampMs: Long,
        nonce: String,
    ): String {
        val bodyHash = if (bodyBytes == null || bodyBytes.isEmpty()) EMPTY_SHA256_HEX else sha256Hex(bodyBytes)
        val canonical = authCanonical(method, pathWithQueryOrWsPath, bodyHash, timestampMs, nonce)
        return ed25519SignUtf8(signPrivRaw32, canonical)
    }

    // --- 3.2 DeviceCert & Register ---

    fun deviceCertCanonical(
        vaultId: String,
        deviceId: String,
        platform: String,
        signPubB64: String,
        kxPubB64: String,
        issuerDeviceId: String,
        issuedAt: Long,
    ): String {
        return listOf(
            "snapbeam-device-cert-v1",
            vaultId,
            deviceId,
            platform,
            signPubB64,
            kxPubB64,
            issuerDeviceId,
            issuedAt.toString(),
        ).joinToString("\n")
    }

    fun signDeviceCert(
        issuerSignPrivRaw32: ByteArray,
        vaultId: String,
        deviceId: String,
        platform: String,
        signPubB64: String,
        kxPubB64: String,
        issuerDeviceId: String,
        issuedAt: Long,
    ): DeviceCertPayload {
        val canonical = deviceCertCanonical(
            vaultId = vaultId,
            deviceId = deviceId,
            platform = platform,
            signPubB64 = signPubB64,
            kxPubB64 = kxPubB64,
            issuerDeviceId = issuerDeviceId,
            issuedAt = issuedAt,
        )
        val sig = ed25519SignUtf8(issuerSignPrivRaw32, canonical)
        return DeviceCertPayload(
            vaultId = vaultId,
            deviceId = deviceId,
            platform = platform,
            signPubB64 = signPubB64,
            kxPubB64 = kxPubB64,
            issuerDeviceId = issuerDeviceId,
            issuedAt = issuedAt,
            signature = sig,
        )
    }

    fun verifyDeviceCert(cert: DeviceCertPayload, issuerSignPubB64: String): Boolean {
        val canonical = deviceCertCanonical(
            vaultId = cert.vaultId,
            deviceId = cert.deviceId,
            platform = cert.platform,
            signPubB64 = cert.signPubB64,
            kxPubB64 = cert.kxPubB64,
            issuerDeviceId = cert.issuerDeviceId,
            issuedAt = cert.issuedAt,
        )
        return ed25519VerifyUtf8(issuerSignPubB64, canonical, cert.signature)
    }

    fun registerCanonical(
        pairCode: String,
        deviceId: String,
        platform: String,
        name: String,
        signPubB64: String,
        kxPubB64: String,
        issuedAt: Long,
    ): String {
        return listOf(
            "snapbeam-register-v1",
            pairCode,
            deviceId,
            platform,
            name,
            signPubB64,
            kxPubB64,
            issuedAt.toString(),
        ).joinToString("\n")
    }

    fun signRegister(
        mySignPrivRaw32: ByteArray,
        pairCode: String,
        deviceId: String,
        platform: String,
        name: String,
        signPubB64: String,
        kxPubB64: String,
        issuedAt: Long,
    ): String {
        val canonical = registerCanonical(
            pairCode = pairCode,
            deviceId = deviceId,
            platform = platform,
            name = name,
            signPubB64 = signPubB64,
            kxPubB64 = kxPubB64,
            issuedAt = issuedAt,
        )
        return ed25519SignUtf8(mySignPrivRaw32, canonical)
    }

    // --- 3.3 SAS 6-digit code ---

    fun sasInput(
        vaultId: String,
        deviceId: String,
        signPubB64: String,
        kxPubB64: String,
    ): String {
        return listOf(
            "snapbeam-sas-v1",
            vaultId,
            deviceId,
            signPubB64,
            kxPubB64,
        ).joinToString("\n")
    }

    fun computeSasCode(
        vaultId: String,
        deviceId: String,
        signPubB64: String,
        kxPubB64: String,
    ): String {
        val h = sha256(sasInput(vaultId, deviceId, signPubB64, kxPubB64).toByteArray(StandardCharsets.UTF_8))
        val uint32Be = ((h[0].toLong() and 0xFFL) shl 24) or
            ((h[1].toLong() and 0xFFL) shl 16) or
            ((h[2].toLong() and 0xFFL) shl 8) or
            (h[3].toLong() and 0xFFL)
        return String.format(Locale.US, "%06d", uint32Be % 1_000_000L)
    }

    fun formatSasGrouped(sasCode: String): String {
        val clean = sasCode.trim()
        return if (clean.length == 6) "${clean.substring(0, 3)} ${clean.substring(3)}" else clean
    }

    // --- 3.4 KeyWrap ---

    fun keyWrapInfo(vaultId: String, epoch: Int, targetDeviceId: String): ByteArray {
        return "snapbeam-keywrap-v1:$vaultId:$epoch:$targetDeviceId".toByteArray(StandardCharsets.UTF_8)
    }

    fun keyWrapAad(vaultId: String, epoch: Int, senderDeviceId: String, targetDeviceId: String): ByteArray {
        return "keywrap:$vaultId:$epoch:$senderDeviceId:$targetDeviceId".toByteArray(StandardCharsets.UTF_8)
    }

    fun keyWrapSigCanonical(
        vaultId: String,
        epoch: Int,
        senderDeviceId: String,
        targetDeviceId: String,
        ephPubB64: String,
        nonceB64: String,
        ciphertextB64: String,
    ): String {
        return listOf(
            "snapbeam-keywrap-sig-v1",
            vaultId,
            epoch.toString(),
            senderDeviceId,
            targetDeviceId,
            ephPubB64,
            nonceB64,
            ciphertextB64,
        ).joinToString("\n")
    }

    fun wrapEpochKey(
        epochKey32: ByteArray,
        vaultId: String,
        epoch: Int,
        senderDeviceId: String,
        senderSignPrivRaw32: ByteArray,
        targetDeviceId: String,
        targetKxPubRaw32: ByteArray,
        ephemeralKeyPair: RawKeyPair = generateX25519KeyPair(),
        nonce12: ByteArray = randomBytes(12),
    ): KeyWrapPayload {
        require(epochKey32.size == 32) { "epoch_key must be 32 bytes" }
        val shared = x25519SharedSecret(ephemeralKeyPair.privateKey, targetKxPubRaw32)
        val wrapKey = hkdfSha256(
            ikm = shared,
            salt = KEYWRAP_SALT,
            info = keyWrapInfo(vaultId, epoch, targetDeviceId),
            outputLength = 32,
        )
        val aad = keyWrapAad(vaultId, epoch, senderDeviceId, targetDeviceId)
        val ct = aes256GcmEncrypt(wrapKey, nonce12, epochKey32, aad)
        val ephPubB64 = b64Encode(ephemeralKeyPair.publicKey)
        val nonceB64 = b64Encode(nonce12)
        val ctB64 = b64Encode(ct)
        val canonical = keyWrapSigCanonical(
            vaultId = vaultId,
            epoch = epoch,
            senderDeviceId = senderDeviceId,
            targetDeviceId = targetDeviceId,
            ephPubB64 = ephPubB64,
            nonceB64 = nonceB64,
            ciphertextB64 = ctB64,
        )
        val signature = ed25519SignUtf8(senderSignPrivRaw32, canonical)
        return KeyWrapPayload(
            vaultId = vaultId,
            epoch = epoch,
            senderDeviceId = senderDeviceId,
            targetDeviceId = targetDeviceId,
            ephPub = ephPubB64,
            nonce = nonceB64,
            ciphertext = ctB64,
            signature = signature,
        )
    }

    fun unwrapEpochKey(
        wrap: KeyWrapPayload,
        myKxPrivRaw32: ByteArray,
        senderSignPubB64: String,
    ): ByteArray {
        val canonical = keyWrapSigCanonical(
            vaultId = wrap.vaultId,
            epoch = wrap.epoch,
            senderDeviceId = wrap.senderDeviceId,
            targetDeviceId = wrap.targetDeviceId,
            ephPubB64 = wrap.ephPub,
            nonceB64 = wrap.nonce,
            ciphertextB64 = wrap.ciphertext,
        )
        require(ed25519VerifyUtf8(senderSignPubB64, canonical, wrap.signature)) {
            "KeyWrap Ed25519 signature verification failed"
        }
        val ephPubRaw = b64Decode(wrap.ephPub)
        val nonce = b64Decode(wrap.nonce)
        val ct = b64Decode(wrap.ciphertext)
        val shared = x25519SharedSecret(myKxPrivRaw32, ephPubRaw)
        val wrapKey = hkdfSha256(
            ikm = shared,
            salt = KEYWRAP_SALT,
            info = keyWrapInfo(wrap.vaultId, wrap.epoch, wrap.targetDeviceId),
            outputLength = 32,
        )
        val aad = keyWrapAad(wrap.vaultId, wrap.epoch, wrap.senderDeviceId, wrap.targetDeviceId)
        val epochKey = aes256GcmDecrypt(wrapKey, nonce, ct, aad)
        require(epochKey.size == 32) { "Unwrapped epoch_key must be 32 bytes" }
        return epochKey
    }

    // --- 3.5 SyncItem Encryption & Decryption ---

    fun deriveItemKey(epochKey32: ByteArray, vaultId: String, itemId: String): ByteArray {
        require(epochKey32.size == 32) { "epoch_key must be 32 bytes" }
        val info = "snapbeam-item-key-v1:$vaultId:$itemId".toByteArray(StandardCharsets.UTF_8)
        return hkdfSha256(epochKey32, ITEM_SALT, info, 32)
    }

    fun encodePlaintextFrame(meta: ItemMeta, rawContent: ByteArray): ByteArray {
        val metaBytes = meta.toCanonicalJson().toByteArray(StandardCharsets.UTF_8)
        val frame = ByteArray(4 + metaBytes.size + rawContent.size)
        val header = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(metaBytes.size).array()
        System.arraycopy(header, 0, frame, 0, 4)
        System.arraycopy(metaBytes, 0, frame, 4, metaBytes.size)
        System.arraycopy(rawContent, 0, frame, 4 + metaBytes.size, rawContent.size)
        return frame
    }

    fun decodePlaintextFrame(frame: ByteArray): DecryptedItem {
        require(frame.size >= 4) { "Plaintext frame too short: ${frame.size}" }
        val metaLenLong = ((frame[0].toLong() and 0xFFL) shl 24) or
            ((frame[1].toLong() and 0xFFL) shl 16) or
            ((frame[2].toLong() and 0xFFL) shl 8) or
            (frame[3].toLong() and 0xFFL)
        require(metaLenLong in 2L..(frame.size - 4).toLong()) {
            "Invalid frame metadata length: $metaLenLong vs total ${frame.size}"
        }
        val metaLen = metaLenLong.toInt()
        val metaJson = String(frame, 4, metaLen, StandardCharsets.UTF_8)
        val meta = ItemMeta.fromJson(metaJson)
        val rawContent = frame.copyOfRange(4 + metaLen, frame.size)
        if (meta.contentSha256.isNotEmpty()) {
            val actualHash = sha256Hex(rawContent)
            require(actualHash == meta.contentSha256.lowercase(Locale.US)) {
                "Item content SHA-256 mismatch"
            }
        }
        return DecryptedItem(meta = meta, rawContent = rawContent)
    }

    fun itemAad(
        vaultId: String,
        itemId: String,
        senderDeviceId: String,
        epoch: Int,
        kind: String,
    ): ByteArray {
        return "item:$vaultId:$itemId:$senderDeviceId:$epoch:$kind".toByteArray(StandardCharsets.UTF_8)
    }

    fun itemSigCanonical(
        vaultId: String,
        itemId: String,
        senderDeviceId: String,
        epoch: Int,
        kind: String,
        blobId: String,
        nonceB64: String,
        ciphertextSha256Hex: String,
        expiresAt: Long,
        burnAfterRead: Boolean,
    ): String {
        return listOf(
            "snapbeam-item-v1",
            vaultId,
            itemId,
            senderDeviceId,
            epoch.toString(),
            kind,
            blobId,
            nonceB64,
            ciphertextSha256Hex,
            expiresAt.toString(),
            if (burnAfterRead) "true" else "false",
        ).joinToString("\n")
    }

    fun encryptItem(
        epochKey32: ByteArray,
        vaultId: String,
        itemId: String,
        senderDeviceId: String,
        senderSignPrivRaw32: ByteArray,
        epoch: Int,
        kind: String,
        meta: ItemMeta,
        rawContent: ByteArray,
        expiresAt: Long,
        blobIdIfLarge: String = "",
        nonce12: ByteArray = randomBytes(12),
    ): EncryptedItemBundle {
        val normalizedMeta = if (meta.contentSha256.isEmpty()) {
            meta.copy(contentSha256 = sha256Hex(rawContent))
        } else {
            meta
        }
        val itemKey = deriveItemKey(epochKey32, vaultId, itemId)
        val frame = encodePlaintextFrame(normalizedMeta, rawContent)
        val aad = itemAad(vaultId, itemId, senderDeviceId, epoch, kind)
        val ct = aes256GcmEncrypt(itemKey, nonce12, frame, aad)
        val ctHash = sha256Hex(ct)
        val nonceB64 = b64Encode(nonce12)
        val isLarge = ct.size > INLINE_PAYLOAD_LIMIT_BYTES
        val effectiveBlobId = if (isLarge) blobIdIfLarge else ""
        val inlinePayload = if (isLarge) "" else b64Encode(ct)
        val blobSize = if (isLarge) ct.size.toLong() else 0L

        val canonical = itemSigCanonical(
            vaultId = vaultId,
            itemId = itemId,
            senderDeviceId = senderDeviceId,
            epoch = epoch,
            kind = kind,
            blobId = effectiveBlobId,
            nonceB64 = nonceB64,
            ciphertextSha256Hex = ctHash,
            expiresAt = expiresAt,
            burnAfterRead = normalizedMeta.burnAfterRead,
        )
        val signatureB64 = ed25519SignUtf8(senderSignPrivRaw32, canonical)
        return EncryptedItemBundle(
            itemId = itemId,
            vaultId = vaultId,
            senderDeviceId = senderDeviceId,
            epoch = epoch,
            kind = kind,
            blobId = effectiveBlobId,
            blobSize = blobSize,
            inlinePayload = inlinePayload,
            ciphertextBytes = ct,
            nonceB64 = nonceB64,
            ciphertextSha256Hex = ctHash,
            expiresAt = expiresAt,
            burnAfterRead = normalizedMeta.burnAfterRead,
            signatureB64 = signatureB64,
        )
    }

    fun decryptItem(
        epochKey32: ByteArray,
        vaultId: String,
        itemId: String,
        senderDeviceId: String,
        senderSignPubB64: String,
        epoch: Int,
        kind: String,
        blobId: String,
        nonceB64: String,
        ciphertextBytes: ByteArray,
        ciphertextSha256Hex: String,
        expiresAt: Long,
        burnAfterRead: Boolean,
        signatureB64: String,
    ): DecryptedItem {
        val actualCtHash = sha256Hex(ciphertextBytes)
        require(actualCtHash == ciphertextSha256Hex.lowercase(Locale.US)) {
            "Ciphertext SHA-256 mismatch"
        }
        val canonical = itemSigCanonical(
            vaultId = vaultId,
            itemId = itemId,
            senderDeviceId = senderDeviceId,
            epoch = epoch,
            kind = kind,
            blobId = blobId,
            nonceB64 = nonceB64,
            ciphertextSha256Hex = ciphertextSha256Hex.lowercase(Locale.US),
            expiresAt = expiresAt,
            burnAfterRead = burnAfterRead,
        )
        require(ed25519VerifyUtf8(senderSignPubB64, canonical, signatureB64)) {
            "SyncItem Ed25519 signature verification failed"
        }
        val itemKey = deriveItemKey(epochKey32, vaultId, itemId)
        val nonce = b64Decode(nonceB64)
        val aad = itemAad(vaultId, itemId, senderDeviceId, epoch, kind)
        val frame = aes256GcmDecrypt(itemKey, nonce, ciphertextBytes, aad)
        return decodePlaintextFrame(frame)
    }

    // --- 3.6 Revoke ---

    fun revokeCanonical(
        vaultId: String,
        targetDeviceId: String,
        newEpoch: Int,
        issuerDeviceId: String,
        issuedAt: Long,
    ): String {
        return listOf(
            "snapbeam-revoke-v1",
            vaultId,
            targetDeviceId,
            newEpoch.toString(),
            issuerDeviceId,
            issuedAt.toString(),
        ).joinToString("\n")
    }

    fun signRevoke(
        issuerSignPrivRaw32: ByteArray,
        vaultId: String,
        targetDeviceId: String,
        newEpoch: Int,
        issuerDeviceId: String,
        issuedAt: Long,
    ): RevokePayload {
        val canonical = revokeCanonical(vaultId, targetDeviceId, newEpoch, issuerDeviceId, issuedAt)
        val sig = ed25519SignUtf8(issuerSignPrivRaw32, canonical)
        return RevokePayload(
            vaultId = vaultId,
            targetDeviceId = targetDeviceId,
            newEpoch = newEpoch,
            issuerDeviceId = issuerDeviceId,
            issuedAt = issuedAt,
            signature = sig,
        )
    }

    private fun startsWith(haystack: ByteArray, prefix: ByteArray): Boolean {
        if (haystack.size < prefix.size) return false
        for (i in prefix.indices) {
            if (haystack[i] != prefix[i]) return false
        }
        return true
    }

    private fun indexOfSubarray(haystack: ByteArray, needle: ByteArray, fromIndex: Int = 0): Int {
        if (needle.isEmpty()) return fromIndex
        val limit = haystack.size - needle.size
        var i = fromIndex
        while (i <= limit) {
            var match = true
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) {
                    match = false
                    break
                }
            }
            if (match) return i
            i++
        }
        return -1
    }

    private const val HEX_CHARS = "0123456789abcdef"
}

private fun StringBuilder.appendJsonString(value: String) {
    append('"')
    for (ch in value) {
        when (ch) {
            '"' -> append("\\\"")
            '\\' -> append("\\\\")
            '\b' -> append("\\b")
            '\u000C' -> append("\\f")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> {
                if (ch.code < 0x20) {
                    append(String.format(Locale.US, "\\u%04x", ch.code))
                } else {
                    append(ch)
                }
            }
        }
    }
    append('"')
}
