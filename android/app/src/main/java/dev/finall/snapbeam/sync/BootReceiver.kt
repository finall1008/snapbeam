package dev.finall.snapbeam.sync

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import dev.finall.snapbeam.SnapBeamApp

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val app = context.applicationContext as? SnapBeamApp ?: return
        if (!app.identityStore.current.isVaultJoined) return
        runCatching {
            SyncForegroundService.start(context, SyncForegroundService.ACTION_REFRESH_OBSERVERS)
        }.onFailure {
            Log.w(TAG, "Failed to restart sync service after $action: ${it.message}")
        }
    }

    companion object {
        private const val TAG = "SnapBeamBootReceiver"
    }
}
