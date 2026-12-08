package com.surge.android.core

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import uniffi.surge_uniffi.FfiOutboundMode
import java.util.concurrent.atomic.AtomicInteger

internal class VpnNotificationManager(private val context: Context) {
    private val manager = context.getSystemService(NotificationManager::class.java)

    init {
        manager.createNotificationChannel(NotificationChannel(STATUS, "VPN 状态", NotificationManager.IMPORTANCE_LOW)
            .apply { setSound(null, null); enableVibration(false); setShowBadge(false) })
        manager.createNotificationChannel(NotificationChannel(SCRIPT, "脚本通知", NotificationManager.IMPORTANCE_DEFAULT))
    }

    fun build(state: SurgeUiState, interactive: Boolean): Notification {
        val status = state.status
        val telemetry = state.telemetry.takeIf { state.vpnRunning && interactive }
        val mode = (status?.outboundMode ?: FfiOutboundMode.RULE).label()
        val subText = (status?.activeProfileName ?: "Surge") + if (status?.mitm?.active == true) " · MITM" else ""
        val speeds = if (telemetry != null) {
            "↓ ${formatRate(telemetry.downloadBps)} · ↑ ${formatRate(telemetry.uploadBps)} · 活跃 ${telemetry.activeConnections}"
        } else {
            if (state.vpnRunning) "VPN 已连接" else "VPN 正在启动"
        }
        val defaultPolicy = state.groups.firstNotNullOfOrNull { group ->
            val selected = status?.selectedPolicies?.get(group.name) ?: group.selectedPolicy
            selected?.takeIf(String::isNotBlank)
        } ?: status?.outboundMode?.label() ?: "—"
        val totals = if (telemetry != null) {
            "累计 ↓ ${formatBytes(telemetry.totalDownloadBytes)} · ↑ ${formatBytes(telemetry.totalUploadBytes)}\n默认代理 $defaultPolicy"
        } else {
            speeds
        }
        return NotificationCompat.Builder(context, STATUS)
            .setContentTitle("Surge · ${mode}模式")
            .setSubText(subText)
            .setContentText(speeds)
            .setStyle(NotificationCompat.BigTextStyle().bigText("$speeds\n$totals".takeIf { totals != speeds } ?: speeds))
            .setSmallIcon(R.drawable.ic_stat_surge)
            .setContentIntent(openApp())
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setOngoing(true)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .addAction(0, "切换模式", serviceAction(SurgeVpnService.ACTION_CYCLE_MODE, 1))
            .addAction(0, "停止 VPN", serviceAction(SurgeVpnService.ACTION_STOP_VPN, 2))
            .build()
    }

    fun update(state: SurgeUiState, interactive: Boolean) { manager.notify(VPN_ID, build(state, interactive)) }

    fun script(title: String?, subtitle: String?, body: String?) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return
        manager.notify(sequence.incrementAndGet(), NotificationCompat.Builder(context, SCRIPT)
            .setSmallIcon(R.drawable.ic_stat_surge)
            .setContentTitle(title)
            .setSubText(subtitle)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setContentIntent(openApp())
            .setAutoCancel(true)
            .build())
    }

    private fun serviceAction(action: String, id: Int): PendingIntent = PendingIntent.getService(
        context, id, Intent(context, SurgeVpnService::class.java).setAction(action),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private fun openApp(): PendingIntent? = context.packageManager.getLaunchIntentForPackage(context.packageName)?.let {
        PendingIntent.getActivity(context, 0, it, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    companion object {
        const val VPN_ID = 1001
        private const val STATUS = "surge_vpn_status"
        private const val SCRIPT = "surge_script_notify"
        private val sequence = AtomicInteger(2000)
    }
}
