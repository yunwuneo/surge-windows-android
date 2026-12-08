package com.surge.android.tile

import android.content.Intent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import java.util.UUID

internal const val EXTRA_VPN_TILE_TOKEN = "com.surge.android.extra.VPN_TILE_TOKEN"
internal val vpnTileLaunch = VpnTileLaunch()

// Both activities use this process-local handoff on the main thread.
internal class VpnTileLaunch {
    private var pendingToken: String? = null

    fun issueToken(flags: Int): String? {
        if (flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return null
        return UUID.randomUUID().toString().also { pendingToken = it }
    }

    fun consumeToken(token: String?, flags: Int): Boolean {
        if (flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0 || token == null || token != pendingToken) {
            return false
        }
        pendingToken = null
        return true
    }
}

// Keep a delivered request through configuration changes without restoring it after process death.
internal class PendingVpnIntro : ViewModel() {
    var pending by mutableStateOf(false)
        private set

    fun request() {
        pending = true
    }

    fun consumeIfReady(disclaimerAccepted: Boolean, reviewWelcome: Boolean): Boolean {
        if (!pending || !disclaimerAccepted || reviewWelcome) return false
        pending = false
        return true
    }
}
