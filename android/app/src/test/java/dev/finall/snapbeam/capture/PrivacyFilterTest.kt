package dev.finall.snapbeam.capture

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PrivacyFilterTest {

    @Test
    fun testExtractOriginPackageFromScreenshot() {
        assertEquals(
            "com.eg.android.AlipayGphone",
            PrivacyFilter.extractOriginPackageFromScreenshot(
                "Screenshot_2026-12-16-10-00-00-123_com.eg.android.AlipayGphone.jpg",
                null,
            ),
        )
        assertEquals(
            "com.tencent.mm",
            PrivacyFilter.extractOriginPackageFromScreenshot(
                "Screenshot_20261216_100000_com.tencent.mm.png",
                null,
            ),
        )
        assertEquals(
            "com.miui.home",
            PrivacyFilter.extractOriginPackageFromScreenshot(
                "Screenshot_20261216_100000.png",
                "com.miui.home",
            ),
        )
    }

    @Test
    fun testShouldFilterScreenshotBlacklist() {
        val blacklist = listOf("com.onepassword.android", "com.eg.android.AlipayGphone")
        assertTrue(
            PrivacyFilter.shouldFilterScreenshot(
                "Screenshot_2026-12-16_com.eg.android.AlipayGphone.jpg",
                null,
                blacklist,
            ),
        )
        assertTrue(
            PrivacyFilter.shouldFilterScreenshot(
                "Screenshot_2026-12-16.png",
                "COM.ONEPASSWORD.ANDROID",
                blacklist,
            ),
        )
        assertFalse(
            PrivacyFilter.shouldFilterScreenshot(
                "Screenshot_2026-12-16_com.twitter.android.jpg",
                null,
                blacklist,
            ),
        )
    }
}
