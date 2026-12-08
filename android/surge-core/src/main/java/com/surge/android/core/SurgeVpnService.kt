package com.surge.android.core

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.surge_uniffi.AndroidVpnCallback
import uniffi.surge_uniffi.PlatformCallbackException
import java.lang.ref.WeakReference
import java.util.concurrent.atomic.AtomicBoolean

class SurgeVpnService : VpnService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val closing = AtomicBoolean()
    private var startJob: Job? = null
    private var notificationJob: Job? = null
    private var foreground = false
    private var receiverRegistered = false
    private var cleanedUp = false
    private lateinit var runtime: SurgeRuntimeHolder
    private lateinit var platform: LibboxPlatformAdapter
    private lateinit var bridge: LibboxEngineBridge
    private lateinit var vpnCallback: AndroidVpnCallback
    private lateinit var notifications: VpnNotificationManager

    override fun onCreate() {
        super.onCreate()
        val reference = WeakReference(this)
        runtime = SurgeRuntimeHolder.get(applicationContext)
        platform = LibboxPlatformAdapter(reference, applicationContext) {
            reference.get()?.networkChanged()
        }
        bridge = LibboxEngineBridge(applicationContext, platform)
        vpnCallback = VpnCallbacks(reference, applicationContext)
        notifications = VpnNotificationManager(applicationContext)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP_VPN -> closeVpn(revoked = false)
            ACTION_CYCLE_MODE -> if (foreground && !closing.get()) {
                serviceScope.launch {
                    try {
                        runtime.cycleOutboundMode()
                        refreshNotification()
                    } catch (error: Exception) {
                        if (error is CancellationException) throw error
                        runtime.reportError("无法切换 VPN 模式。")
                    }
                }
            } else if (!closing.get()) stopSelf(startId)
            ACTION_START_VPN -> startVpn(startId, explicit = true)
            SERVICE_INTERFACE, null -> startVpn(startId, explicit = false)
            else -> if (!foreground) stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    private fun startVpn(startId: Int, explicit: Boolean) {
        if (closing.get()) {
            if (!explicit) return
            if (!foreground) {
                try {
                    val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                    } else {
                        0
                    }
                    ServiceCompat.startForeground(this, VpnNotificationManager.VPN_ID,
                        notifications.build(runtime.state.value, interactive()), type)
                    stopForeground(STOP_FOREGROUND_REMOVE)
                } catch (error: Throwable) {
                    if (error is CancellationException) throw error
                } finally {
                    foreground = false
                    stopSelf(startId)
                }
            }
            runtime.clearPendingVpnStart()
            return
        }
        if (foreground || startJob?.isActive == true) return
        try {
            val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            } else {
                0
            }
            ServiceCompat.startForeground(this, VpnNotificationManager.VPN_ID,
                notifications.build(runtime.state.value, interactive()), type)
            foreground = true
            if (closing.get()) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                foreground = false
                stopSelf(startId)
                if (explicit) runtime.clearPendingVpnStart()
                return
            }
            ContextCompat.registerReceiver(this, screenEvents, IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_ON)
                addAction(Intent.ACTION_SCREEN_OFF)
            }, ContextCompat.RECEIVER_NOT_EXPORTED)
            receiverRegistered = true
            refreshNotification()
        } catch (error: Throwable) {
            if (error is CancellationException) throw error
            runtime.reportVpnStartFailure()
            if (closing.get()) stopSelf(startId) else closeVpn(revoked = false)
            return
        }
        startJob = serviceScope.launch {
            try {
                runtime.beginVpn(bridge, vpnCallback, closing::get)
                refreshNotification()
            } catch (error: Throwable) {
                if (error is CancellationException) throw error
                android.util.Log.e("SurgeVpnService", "beginVpn failed: ${error.javaClass.simpleName}: ${error.message?.take(240)}")
                runtime.reportVpnStartFailure()
                closeVpn(revoked = false)
            }
        }
    }

    private fun networkChanged() {
        if (!closing.get()) runtime.resetAfterNetworkChange(bridge)
    }

    internal fun showScriptNotification(title: String?, subtitle: String?, body: String?) {
        notifications.script(title, subtitle, body)
    }

    private val screenEvents = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            refreshNotification(when (intent?.action) {
                Intent.ACTION_SCREEN_ON -> true
                Intent.ACTION_SCREEN_OFF -> false
                else -> interactive()
            })
        }
    }

    private fun interactive() = getSystemService(PowerManager::class.java).isInteractive

    private fun refreshNotification(screenOn: Boolean = interactive()) {
        if (!foreground || closing.get()) return
        notificationJob?.cancel()
        notifications.update(runtime.state.value, screenOn)
        if (screenOn) notificationJob = serviceScope.launch {
            while (isActive) {
                delay(2_000)
                notifications.update(runtime.state.value, true)
            }
        }
    }

    override fun onRevoke() { closeVpn(revoked = true) }

    private fun closeVpn(revoked: Boolean) {
        if (!closing.compareAndSet(false, true)) return
        serviceScope.launch {
            startJob?.cancel()
            withContext(NonCancellable) {
                try {
                    withContext(Dispatchers.IO) { runtime.endVpn(bridge, revoked, platform::stopMonitor) }
                } catch (_: Exception) {
                    runtime.reportError("Android VPN 已关闭，内核清理返回错误。")
                } finally {
                    cleanedUp = true
                    notificationJob?.cancel()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    foreground = false
                    stopSelf()
                }
            }
        }
    }

    override fun onDestroy() {
        if (receiverRegistered) unregisterReceiver(screenEvents)
        if (!cleanedUp && closing.compareAndSet(false, true)) {
            runtime.cleanUpDestroyedService(bridge, platform::stopMonitor)
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    private class VpnCallbacks(
        private val service: WeakReference<SurgeVpnService>,
        private val context: Context,
    ) : AndroidVpnCallback {
        override fun isVpnPrepared() = service.get()?.let { prepare(it) == null } == true
        override fun protectFd(fd: Int) {
            if (service.get()?.protect(fd) != true) {
                throw PlatformCallbackException.Failed("Android VPN socket protection failed.")
            }
        }
        override fun resolvePackageByUid(uid: UInt) = context.packageByUid(uid.toInt())
        override fun isCaCertInstalled(sha256Fingerprint: String) =
            AndroidCaTrustHelper.isCaCertInstalled(sha256Fingerprint)
    }

    companion object {
        const val ACTION_START_VPN = "com.surge.android.action.START_VPN"
        const val ACTION_STOP_VPN = "com.surge.android.action.STOP_VPN"
        const val ACTION_CYCLE_MODE = "com.surge.android.action.CYCLE_MODE"
    }
}
