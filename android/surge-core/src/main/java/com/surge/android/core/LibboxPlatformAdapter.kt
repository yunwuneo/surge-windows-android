package com.surge.android.core

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.NetworkCapabilities
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import android.util.Log
import androidx.annotation.RequiresApi
import com.surge.android.core.AndroidCaTrustHelper.toPem
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.Notification
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.RoutePrefix
import io.nekohasekai.libbox.RoutePrefixIterator
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import java.lang.ref.WeakReference
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface as JavaNetworkInterface
import io.nekohasekai.libbox.NetworkInterface as BoxNetworkInterface

internal fun defaultRouteAddresses(hasExplicitRoutes: Boolean, ipv4: Boolean, ipv6: Boolean): List<String> =
    if (hasExplicitRoutes) emptyList() else buildList {
        if (ipv4) add("0.0.0.0")
        if (ipv6) add("::")
    }

internal class LibboxPlatformAdapter(
    private val service: WeakReference<SurgeVpnService>,
    private val context: Context,
    onPhysicalNetworkChanged: () -> Unit,
) : PlatformInterface {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val monitor = DefaultInterfaceMonitor(connectivity, onPhysicalNetworkChanged)
    private val tunLock = Any()
    private var tun: ParcelFileDescriptor? = null

    override fun usePlatformAutoDetectInterfaceControl() = true

    override fun autoDetectInterfaceControl(fd: Int) {
        check(service.get()?.protect(fd) == true) { "Android could not protect the socket from VPN routing." }
    }

    override fun openTun(options: TunOptions): Int {
        val vpn = checkNotNull(service.get()) { "VPN service unavailable" }
        check(VpnService.prepare(vpn) == null) { "VPN authorization required" }
        val builder = vpn.Builder().setSession("Surge").setMtu(options.mtu)
        if (!options.strictRoute) builder.allowBypass()
        val ipv4 = options.inet4Address.toList()
        val ipv6 = options.inet6Address.toList()
        (ipv4 + ipv6).forEach { builder.addAddress(it.address(), it.prefix()) }

        if (options.autoRoute) {
            builder.addDnsServer(options.dnsServerAddress.value)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                addModernRoutes(builder, options, ipv4.isNotEmpty(), ipv6.isNotEmpty())
            } else {
                addLegacyRoutes(builder, options.inet4RouteRange, options.inet4RouteAddress,
                    options.inet4RouteExcludeAddress, ipv4.isNotEmpty(), "0.0.0.0")
                addLegacyRoutes(builder, options.inet6RouteRange, options.inet6RouteAddress,
                    options.inet6RouteExcludeAddress, ipv6.isNotEmpty(), "::")
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
            if (options.isHTTPProxyEnabled) {
                builder.setHttpProxy(ProxyInfo.buildDirectProxy(
                    options.httpProxyServer, options.httpProxyServerPort, options.httpProxyBypassDomain.toList(),
                ))
            }
        }

        val ownPackage = context.packageName
        val allow = options.includePackage.toList()
        if (allow.isNotEmpty()) {
            val installed = allow.distinct().filter { it != ownPackage }.count { name ->
                try {
                    builder.addAllowedApplication(name)
                    true
                } catch (_: PackageManager.NameNotFoundException) {
                    false
                }
            }
            // An empty Builder allowlist captures all apps, including Surge itself.
            check(installed > 0) { "VPN allowlist contains no installed application other than Surge." }
        } else {
            builder.addDisallowedApplication(ownPackage)
            options.excludePackage.toList().distinct().filter { it != ownPackage }.forEach { name ->
                try {
                    builder.addDisallowedApplication(name)
                } catch (_: PackageManager.NameNotFoundException) {
                    // The app may have been uninstalled since the profile was created.
                }
            }
        }

        return synchronized(tunLock) {
            check(tun == null) { "The previous VPN interface is still open" }
            val pfd = builder.establish() ?: error("Android did not establish the VPN interface")
            tun = pfd
            pfd.fd
        }
    }

    fun closeTun() = synchronized(tunLock) {
        val pfd = tun
        tun = null
        pfd?.close()
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private fun addModernRoutes(builder: VpnService.Builder, options: TunOptions, ipv4: Boolean, ipv6: Boolean) {
        val routes = options.inet4RouteAddress.toList() + options.inet6RouteAddress.toList()
        routes.forEach { builder.addRoute(it.toIpPrefix()) }
        defaultRouteAddresses(routes.isNotEmpty(), ipv4, ipv6).forEach {
            builder.addRoute(it, 0)
        }
        (options.inet4RouteExcludeAddress.toList() + options.inet6RouteExcludeAddress.toList())
            .forEach { builder.excludeRoute(it.toIpPrefix()) }
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private fun RoutePrefix.toIpPrefix() = IpPrefix(InetAddress.getByName(address()), prefix())

    private fun addLegacyRoutes(
        builder: VpnService.Builder, ranges: RoutePrefixIterator, routes: RoutePrefixIterator,
        excludes: RoutePrefixIterator, present: Boolean, fallback: String,
    ) {
        val prefixes = ranges.toList()
        if (prefixes.isNotEmpty()) {
            prefixes.forEach { builder.addRoute(it.address(), it.prefix()) }
        } else if (!excludes.hasNext()) {
            val explicit = routes.toList()
            explicit.forEach { builder.addRoute(it.address(), it.prefix()) }
            if (explicit.isEmpty() && present) builder.addRoute(fallback, 0)
        }
    }

    override fun useProcFS() = false

    override fun findConnectionOwner(
        ipProtocol: Int, sourceAddress: String, sourcePort: Int, destinationAddress: String, destinationPort: Int,
    ): Int = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        runCatching {
            connectivity.getConnectionOwnerUid(
                ipProtocol, InetSocketAddress(sourceAddress, sourcePort),
                InetSocketAddress(destinationAddress, destinationPort),
            )
        }.getOrDefault(-1)
    } else {
        -1
    }

    override fun packageNameByUid(uid: Int): String = context.packageByUid(uid).orEmpty()

    @Suppress("DEPRECATION")
    override fun uidByPackageName(packageName: String): Int = context.packageManager.getPackageUid(packageName, 0)

    // v1.12.12 always uses the platform's monitor when a platform adapter is supplied.
    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) = monitor.start(listener)
    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) = monitor.stop()
    fun stopMonitor() = monitor.stop()

    @Suppress("DEPRECATION")
    override fun getInterfaces(): NetworkInterfaceIterator {
        val networks = connectivity.allNetworks.mapNotNull { network ->
            val properties = connectivity.getLinkProperties(network) ?: return@mapNotNull null
            val capabilities = connectivity.getNetworkCapabilities(network) ?: return@mapNotNull null
            properties.interfaceName to (properties to capabilities)
        }.toMap()
        val interfaces = JavaNetworkInterface.getNetworkInterfaces()?.toList().orEmpty().mapNotNull { nic ->
            runCatching {
                val (links, caps) = networks[nic.name] ?: (null to null)
                BoxNetworkInterface().apply {
                    name = nic.name
                    index = nic.index
                    mtu = nic.mtu
                    addresses = BoxStrings(nic.interfaceAddresses.map { address ->
                        "${address.address.hostAddress.orEmpty().substringBefore('%')}/${address.networkPrefixLength}"
                    })
                    dnsServer = BoxStrings(links?.dnsServers.orEmpty().mapNotNull { it.hostAddress?.substringBefore('%') })
                    type = when {
                        caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> Libbox.InterfaceTypeWIFI
                        caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> Libbox.InterfaceTypeCellular
                        caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> Libbox.InterfaceTypeEthernet
                        else -> Libbox.InterfaceTypeOther
                    }
                    metered = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
                    flags = (if (nic.isUp) OsConstants.IFF_UP or OsConstants.IFF_RUNNING else 0) or
                        (if (nic.isLoopback) OsConstants.IFF_LOOPBACK else 0) or
                        (if (nic.isPointToPoint) OsConstants.IFF_POINTOPOINT else 0) or
                        (if (nic.supportsMulticast()) OsConstants.IFF_MULTICAST else 0)
                }
            }.getOrNull()
        }.iterator()
        return object : NetworkInterfaceIterator {
            override fun hasNext() = interfaces.hasNext()
            override fun next(): BoxNetworkInterface = interfaces.next()
        }
    }

    override fun underNetworkExtension() = false
    override fun includeAllNetworks() = false
    override fun localDNSTransport(): LocalDNSTransport? = null
    override fun readWIFIState(): WIFIState? = null
    override fun clearDNSCache() = Unit
    override fun systemCertificates(): StringIterator = BoxStrings(
        runCatching { AndroidCaTrustHelper.systemCertificates().map { it.toPem() } }.getOrDefault(emptyList()),
    )

    override fun sendNotification(notification: Notification) {
        service.get()?.showScriptNotification(notification.title, notification.subtitle, notification.body)
    }

    override fun writeLog(message: String) {
        // Native diagnostics can contain the compiled config and Clash API credentials.
        if (message.startsWith("FATAL", ignoreCase = true)) Log.w("SurgeLibbox", "libbox reported a fatal error")
    }
}

internal fun Context.packageByUid(uid: Int): String? =
    if (uid == 1000) "android" else packageManager.getPackagesForUid(uid)?.firstOrNull()

private fun StringIterator?.toList(): List<String> = buildList {
    if (this@toList != null) while (this@toList.hasNext()) add(this@toList.next())
}

private fun RoutePrefixIterator.toList(): List<RoutePrefix> = buildList {
    while (this@toList.hasNext()) add(this@toList.next())
}

private class BoxStrings(private val values: List<String>) : StringIterator {
    private val iterator = values.iterator()
    override fun len() = values.size
    override fun hasNext() = iterator.hasNext()
    override fun next(): String = iterator.next()
}
