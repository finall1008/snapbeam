package dev.finall.snapbeam.capture

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64

class RootClipboardParserTest {

    @Test
    fun parseDaemonLine_parsesReadyClipImageUriSkippedAndError() {
        assertEquals(
            RootClipboardMonitor.DaemonEvent.Ready(2000),
            RootClipboardMonitor.parseDaemonLine("""{"type":"ready","uid":2000}"""),
        )

        val text = "Hello SnapBeam 中文剪贴板 🚀"
        val b64 = Base64.getEncoder().encodeToString(text.toByteArray(StandardCharsets.UTF_8))
        assertEquals(
            RootClipboardMonitor.DaemonEvent.Clip(text = text, sourcePkg = "com.tencent.mm"),
            RootClipboardMonitor.parseDaemonLine("""{"type":"clip","text_b64":"$b64","source_pkg":"com.tencent.mm"}"""),
        )

        assertEquals(
            RootClipboardMonitor.DaemonEvent.ImageUri(
                uri = "content://com.tencent.mm.fileprovider/shared/img.png",
                mime = "image/png",
                sourcePkg = "com.tencent.mm",
            ),
            RootClipboardMonitor.parseDaemonLine(
                """{"type":"image_uri","uri":"content://com.tencent.mm.fileprovider/shared/img.png","mime":"image/png","source_pkg":"com.tencent.mm"}""",
            ),
        )

        assertEquals(
            RootClipboardMonitor.DaemonEvent.Skipped(reason = "sensitive", sourcePkg = "com.onepassword.android"),
            RootClipboardMonitor.parseDaemonLine("""{"type":"skip","reason":"sensitive","source_pkg":"com.onepassword.android"}"""),
        )

        assertEquals(
            RootClipboardMonitor.DaemonEvent.Error(message = "boom"),
            RootClipboardMonitor.parseDaemonLine("""{"type":"error","message":"boom"}"""),
        )
    }

    @Test
    fun detectImageFormat_identifiesMagicBytesAndRejectsNonImages() {
        val png = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00)
        val jpg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte())
        val webp = "RIFF1234WEBP".toByteArray(StandardCharsets.US_ASCII)
        val gif = "GIF89a".toByteArray(StandardCharsets.US_ASCII)
        val heic = byteArrayOf(0, 0, 0, 24, 'f'.code.toByte(), 't'.code.toByte(), 'y'.code.toByte(), 'p'.code.toByte(), 'h'.code.toByte(), 'e'.code.toByte(), 'i'.code.toByte(), 'c'.code.toByte())
        val errText = "Error while accessing provider".toByteArray(StandardCharsets.UTF_8)

        assertEquals("image/png" to "png", RootClipboardMonitor.detectImageFormat(png, "*/*"))
        assertEquals("image/jpeg" to "jpg", RootClipboardMonitor.detectImageFormat(jpg, null))
        assertEquals("image/webp" to "webp", RootClipboardMonitor.detectImageFormat(webp, null))
        assertEquals("image/gif" to "gif", RootClipboardMonitor.detectImageFormat(gif, null))
        assertEquals("image/heif" to "heic", RootClipboardMonitor.detectImageFormat(heic, "image/heic"))
        assertNull(RootClipboardMonitor.detectImageFormat(errText, "image/png"))
        assertNull(RootClipboardMonitor.detectImageFormat(byteArrayOf(), "image/png"))
    }

    @Test
    fun parseDaemonLine_ignoresMalformedOrBlankLines() {
        assertNull(RootClipboardMonitor.parseDaemonLine(""))
        assertNull(RootClipboardMonitor.parseDaemonLine("   "))
        assertNull(RootClipboardMonitor.parseDaemonLine("not json"))
        assertNull(RootClipboardMonitor.parseDaemonLine("""{"type":"clip","text_b64":"!!invalid!!"}"""))
        assertNull(RootClipboardMonitor.parseDaemonLine("""{"type":"image_uri","uri":""}"""))
        assertNull(RootClipboardMonitor.parseDaemonLine("""{"type":"unknown"}"""))
    }
}
