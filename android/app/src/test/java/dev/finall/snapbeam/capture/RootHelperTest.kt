package dev.finall.snapbeam.capture

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RootHelperTest {

    @Test
    fun toDataMediaPath_mapsEmulatedStorageCorrectly() {
        assertEquals(
            "/data/media/0/Pictures/Screenshots/shot.jpg",
            RootHelper.toDataMediaPath("/storage/emulated/0/Pictures/Screenshots/shot.jpg"),
        )
        assertEquals(
            "/data/media/10/DCIM/Screenshots/a.png",
            RootHelper.toDataMediaPath("/storage/emulated/10/DCIM/Screenshots/a.png"),
        )
        assertNull(RootHelper.toDataMediaPath("/sdcard/Pictures/shot.png"))
        assertNull(RootHelper.toDataMediaPath("/storage/emulated/0"))
    }

    @Test
    fun buildRootDeleteScript_includesContentDeleteRmAndScanFile() {
        val uri = "content://media/external/images/media/12345"
        val path = "/storage/emulated/0/Pictures/Screenshots/Screenshot_2026-12-16-18-52-32-146_com.miui.home.jpg"
        val script = RootHelper.buildRootDeleteScript(uri, path)

        assertTrue(script.contains("content delete --user 0 --uri '$uri'"))
        assertTrue(script.contains("rm -f '$path'"))
        assertTrue(script.contains("rm -f '/data/media/0/Pictures/Screenshots/Screenshot_2026-12-16-18-52-32-146_com.miui.home.jpg'"))
        assertTrue(script.contains("content call --user 0 --uri content://media --method scan_file --arg '$path'"))
        assertTrue(script.contains("SNAPBEAM_FILE_GONE=1"))
    }

    @Test
    fun buildRootDeleteScript_escapesSingleQuotesAndSpaces() {
        val uri = "content://media/external/images/media/99"
        val path = "/storage/emulated/0/Pictures/Screenshots/it's a shot.png"
        val script = RootHelper.buildRootDeleteScript(uri, path)

        assertTrue(script.contains("'\\''"))
        assertTrue(script.contains("'/storage/emulated/0/Pictures/Screenshots/it'\\''s a shot.png'"))
        assertTrue(script.contains("'/data/media/0/Pictures/Screenshots/it'\\''s a shot.png'"))
    }

    @Test
    fun buildRootDeleteScript_contentUriOnly() {
        val uri = "content://media/external/images/media/88"
        val script = RootHelper.buildRootDeleteScript(uri, null)
        assertEquals("content delete --user 0 --uri '$uri' >/dev/null 2>&1 || true", script)
    }
}
