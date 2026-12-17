package dev.finall.snapbeam.storage

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class ClipboardImageCacheTest {

    @Test
    fun extensionForMimeOrBytes_detectsMagicBytesAndFallsBackToMime() {
        val png = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        val jpg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE1.toByte())
        val webp = "RIFF1234WEBP".toByteArray()
        val gif = "GIF89a".toByteArray()

        assertEquals("png", ClipboardImageCache.extensionForMimeOrBytes("application/octet-stream", png))
        assertEquals("jpg", ClipboardImageCache.extensionForMimeOrBytes("image/png", jpg))
        assertEquals("webp", ClipboardImageCache.extensionForMimeOrBytes("image/png", webp))
        assertEquals("gif", ClipboardImageCache.extensionForMimeOrBytes("image/png", gif))
        assertEquals("jpg", ClipboardImageCache.extensionForMimeOrBytes("image/jpeg", byteArrayOf(1, 2, 3)))
        assertEquals("png", ClipboardImageCache.extensionForMimeOrBytes("unknown", byteArrayOf(1, 2, 3)))
    }

    @Test
    fun pruneOldFiles_keepsOnlyMostRecentTwentyFiles() {
        val dir = Files.createTempDirectory("snapbeam-cache-test").toFile()
        try {
            for (i in 1..25) {
                val f = File(dir, "clip_${i}.png")
                f.writeBytes(byteArrayOf(i.toByte()))
                f.setLastModified(1_000_000L + i * 1_000L)
            }
            ClipboardImageCache.pruneOldFiles(dir, maxFiles = 20)
            val remaining = dir.listFiles()?.map { it.name }?.toSet().orEmpty()
            assertEquals(20, remaining.size)
            for (oldIdx in 1..5) {
                assertFalse("Old file clip_${oldIdx}.png should be pruned", remaining.contains("clip_${oldIdx}.png"))
            }
            for (newIdx in 6..25) {
                assertTrue("Recent file clip_${newIdx}.png should remain", remaining.contains("clip_${newIdx}.png"))
            }
        } finally {
            dir.deleteRecursively()
        }
    }
}
