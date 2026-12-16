package dev.finall.snapbeam.capture

import android.content.ClipData
import android.content.ClipDescription
import java.util.Locale

object PrivacyFilter {

    private val SCREENSHOT_PKG_REGEX = Regex(
        """.*_([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+)\.(?:png|jpg|jpeg|webp)$""",
        RegexOption.IGNORE_CASE,
    )

    fun isClipboardSensitive(clipData: ClipData?): Boolean {
        val extras = clipData?.description?.extras ?: return false
        if (extras.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false)) return true
        if (extras.getBoolean("android.content.extra.IS_SENSITIVE", false)) return true
        return false
    }

    fun isPackageBlacklisted(packageName: String?, blacklist: List<String>): Boolean {
        val clean = packageName?.trim()?.lowercase(Locale.US) ?: return false
        if (clean.isEmpty()) return false
        return blacklist.any { it.trim().lowercase(Locale.US) == clean }
    }

    fun extractOriginPackageFromScreenshot(displayName: String?, ownerPackage: String? = null): String {
        if (!displayName.isNullOrBlank()) {
            val match = SCREENSHOT_PKG_REGEX.find(displayName.trim())
            if (match != null) {
                return match.groupValues[1]
            }
        }
        return ownerPackage?.trim().orEmpty()
    }

    fun shouldFilterScreenshot(
        displayName: String?,
        ownerPackage: String?,
        blacklist: List<String>,
    ): Boolean {
        val origin = extractOriginPackageFromScreenshot(displayName, ownerPackage)
        return isPackageBlacklisted(origin, blacklist)
    }

    fun extractPlainText(clipData: ClipData?): String? {
        if (clipData == null || clipData.itemCount <= 0) return null
        if (isClipboardSensitive(clipData)) return null
        val text = clipData.getItemAt(0)?.text?.toString() ?: return null
        return text.takeIf { it.isNotBlank() }
    }
}
