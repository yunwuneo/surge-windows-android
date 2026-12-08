package com.surge.android.tile

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.surge.android.R
import com.surge.android.core.SurgeRuntimeHolder
import com.surge.android.core.SurgeUiState
import com.surge.android.core.label
import com.surge.android.ui.components.isDisclaimerAccepted
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

class SurgeQsTileService : TileService() {
    private val runtime by lazy { SurgeRuntimeHolder.get(applicationContext) }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var listening: Job? = null

    override fun onStartListening() {
        super.onStartListening()
        runtime.refreshVpnPermission()
        listening?.cancel()
        listening = scope.launch { runtime.state.collect(::updateTile) }
    }

    override fun onStopListening() {
        listening?.cancel()
        listening = null
        super.onStopListening()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) unlockAndRun { toggle() } else toggle()
    }

    private fun toggle() {
        val ui = runtime.state.value
        when {
            !ui.vpnRunning && !isDisclaimerAccepted(this) -> requestAuthorization()
            ui.loading || ui.connecting || ui.status == null -> return
            ui.vpnRunning -> runtime.stopVpn()
            VpnService.prepare(this) == null -> runtime.startVpn()
            else -> requestAuthorization()
        }
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    @Suppress("DEPRECATION")
    private fun requestAuthorization() {
        val intent = Intent(this, VpnTileEntryActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 20, intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
        } else {
            // Android 8–13 only provide the Intent overload.
            startActivityAndCollapse(intent)
        }
    }

    private fun updateTile(state: SurgeUiState) {
        val tile = qsTile ?: return
        val needsDisclaimer = !state.vpnRunning && !isDisclaimerAccepted(this)
        tile.state = when {
            needsDisclaimer -> Tile.STATE_INACTIVE
            state.loading || state.connecting || state.status == null -> Tile.STATE_UNAVAILABLE
            state.vpnRunning -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        tile.icon = Icon.createWithResource(this, if (state.vpnRunning) R.drawable.ic_qs_surge_on else R.drawable.ic_qs_surge_off)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                needsDisclaimer -> "需要确认免责声明"
                state.loading -> "初始化中"
                state.connecting -> "连接中"
                state.vpnRunning -> state.status?.outboundMode?.label()
                else -> "已停止"
            }
        }
        tile.updateTile()
    }
}
