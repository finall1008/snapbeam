package dev.finall.snapbeam.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.MediaStore
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts

class MediaDeleteConfirmActivity : ComponentActivity() {

    private val deleteLauncher = registerForActivityResult(
        ActivityResultContracts.StartIntentSenderForResult(),
    ) { result ->
        val msg = if (result.resultCode == RESULT_OK) {
            "已删除本地截图"
        } else {
            "已取消删除本地截图"
        }
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
        finish()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val uri: Uri? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(EXTRA_MEDIA_URI, Uri::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(EXTRA_MEDIA_URI)
        }

        if (uri == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            finish()
            return
        }

        runCatching {
            val pendingIntent = MediaStore.createDeleteRequest(contentResolver, listOf(uri))
            deleteLauncher.launch(IntentSenderRequest.Builder(pendingIntent.intentSender).build())
        }.onFailure { err ->
            Toast.makeText(this, "无法发起本地删除确认：${err.message}", Toast.LENGTH_SHORT).show()
            finish()
        }
    }

    companion object {
        const val EXTRA_MEDIA_URI = "media_uri"

        fun launch(context: Context, uri: Uri): Boolean {
            val intent = Intent(context, MediaDeleteConfirmActivity::class.java).apply {
                putExtra(EXTRA_MEDIA_URI, uri)
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_NO_ANIMATION or
                        Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS,
                )
            }
            context.startActivity(intent)
            return true
        }
    }
}
