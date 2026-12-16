package dev.finall.snapbeam.capture

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64

class RootClipboardParserTest {

    @Test
    fun parseDaemonLine_parsesReadyClipSkippedAndError() {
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
            RootClipboardMonitor.DaemonEvent.Skipped(reason = "sensitive", sourcePkg = "com.onepassword.android"),
            RootClipboardMonitor.parseDaemonLine("""{"type":"skip","reason":"sensitive","source_pkg":"com.onepassword.android"}"""),
        )

        assertEquals(
            RootClipboardMonitor.DaemonEvent.Error(message = "boom"),
            RootClipboardMonitor.parseDaemonLine("""{"type":"error","message":"boom"}"""),
        )
    }

    @Test
    fun parseDaemonLine_ignoresMalformedOrBlankLines() {
        assertNull(RootClipboardMonitor.parseDaemonLine(""))
        assertNull(RootClipboardMonitor.parseDaemonLine("   "))
        assertNull(RootClipboardMonitor.parseDaemonLine("not json"))
        assertNull(RootClipboardMonitor.parseDaemonLine("""{"type":"clip","text_b64":"!!invalid!!"}"""))
        assertNull(RootClipboardMonitor.parseDaemonLine("""{"type":"unknown"}"""))
    }
}
