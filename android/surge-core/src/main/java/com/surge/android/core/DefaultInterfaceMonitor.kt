package com.surge.android.core

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Handler
import android.os.HandlerThread
import io.nekohasekai.libbox.InterfaceUpdateListener
import java.net.NetworkInterface

internal class DefaultInterfaceMonitor(
    private val connectivity: ConnectivityManager,
    private val onPhysicalNetworkChanged: () -> Unit,
) {
    private val lock = Any()
    private var subscription: Subscription? = null

    fun start(listener: InterfaceUpdateListener) {
        synchronized(lock) {
            unregister()
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val thread = HandlerThread("surge-net-monitor").apply { start() }
            val callback = Subscription(listener, thread)
            subscription = callback
            try {
                connectivity.requestNetwork(request, callback, Handler(thread.looper))
            } catch (error: Throwable) {
                subscription = null
                thread.quitSafely()
                throw error
            }
        }
    }

    fun stop() = synchronized(lock) { unregister() }

    private fun unregister() {
        val callback = subscription ?: return
        subscription = null
        try {
            connectivity.unregisterNetworkCallback(callback)
        } finally {
            callback.thread.quitSafely()
        }
    }

    private inner class Subscription(
        private val listener: InterfaceUpdateListener,
        val thread: HandlerThread,
    ) :
        ConnectivityManager.NetworkCallback() {
        private var currentNetwork: Network? = null
        private var last: InterfaceState? = null
        private var caps: NetworkCapabilities? = null
        private var links: LinkProperties? = null

        override fun onAvailable(network: Network) {
            currentNetwork = network
            caps = null
            links = null
        }

        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            if (network != currentNetwork) return
            caps = capabilities
            publish()
        }

        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            if (network != currentNetwork) return
            links = properties
            publish()
        }

        override fun onLost(network: Network) {
            if (network != currentNetwork) return
            currentNetwork = null
            caps = null
            links = null
            deliver(InterfaceState(null, "", -1, false, false))
        }

        private fun publish() {
            val capabilities = caps ?: return
            val name = links?.interfaceName ?: return
            val index = runCatching { NetworkInterface.getByName(name)?.index }.getOrNull() ?: return
            deliver(InterfaceState(
                currentNetwork, name, index,
                !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
                !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED),
            ))
        }

        private fun deliver(next: InterfaceState) {
            if (synchronized(lock) { subscription !== this }) return
            val previous = last
            if (previous == next) return
            last = next
            listener.updateDefaultInterface(next.name, next.index, next.expensive, next.constrained)
            if (previous != null && (previous.network != next.network || previous.index != next.index)) {
                onPhysicalNetworkChanged()
            }
        }
    }

    private data class InterfaceState(
        val network: Network?, val name: String, val index: Int, val expensive: Boolean, val constrained: Boolean,
    )
}
