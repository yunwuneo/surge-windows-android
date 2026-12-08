package com.surge.android.core

import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import uniffi.surge_uniffi.AndroidVpnCallback
import uniffi.surge_uniffi.FfiCaTrustStatus
import uniffi.surge_uniffi.FfiControllerConfig
import uniffi.surge_uniffi.FfiExternalResourcesSnapshot
import uniffi.surge_uniffi.FfiHttpPhase
import uniffi.surge_uniffi.FfiMitmCaInfo
import uniffi.surge_uniffi.FfiOutboundMode
import uniffi.surge_uniffi.FfiPersistentStoreEntry
import uniffi.surge_uniffi.FfiPolicyGroupSummary
import uniffi.surge_uniffi.FfiProfileSummary
import uniffi.surge_uniffi.FfiProxyNodeSummary
import uniffi.surge_uniffi.FfiRuleEvalInput
import uniffi.surge_uniffi.FfiRuntimeEvent
import uniffi.surge_uniffi.FfiRuntimeStatus
import uniffi.surge_uniffi.FfiScriptLogEntry
import uniffi.surge_uniffi.FfiTelemetrySnapshot
import uniffi.surge_uniffi.RuntimeEventCallback
import uniffi.surge_uniffi.SurgeAndroidController
import java.lang.ref.WeakReference

enum class SurgeThemeMode(val label: String) {
    SYSTEM("跟随系统"), LIGHT("浅色"), DARK("深色"),
}

data class SurgeUiState(
    val loading: Boolean = true,
    val connecting: Boolean = false,
    val status: FfiRuntimeStatus? = null,
    val telemetry: FfiTelemetrySnapshot? = null,
    val profile: FfiProfileSummary? = null,
    val profiles: List<String> = emptyList(),
    val groups: List<FfiPolicyGroupSummary> = emptyList(),
    val nodes: List<FfiProxyNodeSummary> = emptyList(),
    val externalResources: FfiExternalResourcesSnapshot? = null,
    val ca: FfiMitmCaInfo? = null,
    val scriptLogs: List<FfiScriptLogEntry> = emptyList(),
    val persistentStore: List<FfiPersistentStoreEntry> = emptyList(),
    val themeMode: SurgeThemeMode = SurgeThemeMode.SYSTEM,
    val notification: FfiRuntimeEvent.ScriptNotification? = null,
    val error: String? = null,
    val vpnPermissionRequired: Boolean = false,
    val vpnConflict: Boolean = false,
) {
    val vpnRunning: Boolean get() = status?.let { it.engineRunning && it.tunEnabled && !it.demoMode } == true
}

fun FfiOutboundMode.label(): String = when (this) {
    FfiOutboundMode.RULE -> "规则"
    FfiOutboundMode.GLOBAL -> "全局"
    FfiOutboundMode.DIRECT -> "直连"
}

class SurgeRuntimeHolder private constructor(private val context: Application) {
    private val preferences = context.getSharedPreferences("surge-ui", Context.MODE_PRIVATE)
    private val mutableState = MutableStateFlow(SurgeUiState(
        themeMode = SurgeThemeMode.entries.firstOrNull { it.name == preferences.getString("theme", null) }
            ?: SurgeThemeMode.SYSTEM,
        vpnPermissionRequired = VpnService.prepare(context) != null,
    ))
    val state = mutableState.asStateFlow()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val initLock = Mutex()
    private val vpnLifecycle = Mutex()
    @Volatile private var controller: SurgeAndroidController? = null
    private var attachedBridge: LibboxEngineBridge? = null
    private val events = Events(this)

    private class Events(holder: SurgeRuntimeHolder) : RuntimeEventCallback {
        private val owner = WeakReference(holder)
        override fun onEvent(event: FfiRuntimeEvent) { owner.get()?.enqueueEvent(event) }
    }

    private fun enqueueEvent(event: FfiRuntimeEvent) {
        scope.launch(Dispatchers.Main) {
            try {
                acceptEvent(event)
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                reportError("无法刷新 Surge 运行状态。")
            }
        }
    }

    init {
        scope.launch {
            try {
                val active = getController()
                refreshProfile(active)
                refreshStatus(active)
                refreshCa(active)
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                reportError(SurgeNativeLoader.error ?: "无法初始化 Surge，请检查默认配置和原生组件。")
            } catch (_: LinkageError) {
                reportError("Surge 原生库与 Kotlin 绑定无法连接。")
            } finally {
                mutableState.update { it.copy(loading = false) }
            }
        }
        scope.launch {
            while (true) {
                val active = controller
                if (active != null && mutableState.value.status?.let { it.engineRunning || it.demoMode } == true) {
                    val snapshot = withContext(Dispatchers.IO) { active.getTelemetrySnapshot() }
                    mutableState.update { it.copy(telemetry = snapshot) }
                }
                delay(1_000)
            }
        }
    }

    private suspend fun getController(): SurgeAndroidController = initLock.withLock {
        controller?.let { return@withLock it }
        withContext(Dispatchers.IO) {
            SurgeNativeLoader.error?.let { error(it) }
            val profile = context.assets.open("default.conf").bufferedReader(Charsets.UTF_8).use { it.readText() }
            SurgeAndroidController(FfiControllerConfig(
                dataDir = context.filesDir.resolve("surge").absolutePath,
                defaultConfText = profile,
                controllerAddr = null,
                tunStack = "gvisor",
                tunMtu = null,
                strictRoute = true,
                enableHttpProxy = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q,
                findProcess = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q,
                excludePackages = emptyList(),
                includePackages = emptyList(),
                initialTunEnabled = true,
                initialMitmEnabled = false,
            )).also { next ->
                try {
                    next.setEventCallback(events)
                    next.startBackgroundServices()
                    controller = next
                } catch (error: Throwable) {
                    next.setEventCallback(null)
                    next.close()
                    throw error
                }
            }
        }
    }

    private suspend fun acceptEvent(event: FfiRuntimeEvent) {
        val active = controller ?: return
        when (event) {
            is FfiRuntimeEvent.EngineStatusChanged -> mutableState.update { it.copy(status = event.status) }
            is FfiRuntimeEvent.ProfileRevisionChanged -> refreshProfile(active)
            is FfiRuntimeEvent.ExternalResourcesUpdated -> {
                mutableState.update { it.copy(externalResources = event.snapshot) }
                refreshPolicies(active)
            }
            is FfiRuntimeEvent.MitmStatusChanged -> refreshCa(active)
            is FfiRuntimeEvent.ScriptLogsUpdated -> refreshScriptLogs(active)
            is FfiRuntimeEvent.ScriptNotification -> {
                mutableState.update { it.copy(notification = event) }
                VpnNotificationManager(context).script(event.title, event.subtitle, event.body)
            }
            is FfiRuntimeEvent.Error -> reportError("运行操作失败（${event.operation}）")
        }
    }

    private suspend fun refreshProfile(active: SurgeAndroidController) {
        withContext(Dispatchers.IO) {
            val profile = active.getProfileSummary()
            val profiles = active.listProfiles()
            val external = active.getExternalResourcesStatus()
            mutableState.update { it.copy(profile = profile, profiles = profiles, externalResources = external) }
            refreshPolicies(active)
        }
    }

    private suspend fun refreshPolicies(active: SurgeAndroidController) {
        val groups = active.listPolicyGroups()
        val nodes = active.listProxyNodes()
        mutableState.update { it.copy(groups = groups, nodes = nodes) }
    }

    private suspend fun refreshStatus(active: SurgeAndroidController) {
        val status = active.getStatus()
        val telemetry = active.getTelemetrySnapshot()
        mutableState.update { it.copy(status = status, telemetry = telemetry) }
    }

    private suspend fun refreshCa(active: SurgeAndroidController) = withContext(Dispatchers.IO) {
        val ca = active.getMitmCaInfo()
        val trusted = ca.sha256Fingerprint?.let(AndroidCaTrustHelper::isCaCertInstalled) == true
        val checked = when {
            !ca.exists || ca.trustStatus == FfiCaTrustStatus.EXPIRED -> ca
            trusted -> ca.copy(trustStatus = FfiCaTrustStatus.TRUSTED)
            else -> ca.copy(trustStatus = FfiCaTrustStatus.MANUAL_REQUIRED)
        }
        mutableState.update { it.copy(ca = checked) }
    }

    private suspend fun refreshScriptLogs(active: SurgeAndroidController) = withContext(Dispatchers.IO) {
        val logs = active.getScriptLogs(null, null, 300u)
        mutableState.update { it.copy(scriptLogs = logs) }
    }

    private suspend fun <T> call(action: suspend SurgeAndroidController.() -> T): T =
        withContext(Dispatchers.IO) { getController().action() }

    fun setThemeMode(mode: SurgeThemeMode) {
        preferences.edit().putString("theme", mode.name).apply()
        mutableState.update { it.copy(themeMode = mode) }
    }

    fun refreshVpnPermission() {
        val needsPermission = VpnService.prepare(context) != null
        mutableState.update {
            it.copy(vpnPermissionRequired = needsPermission, vpnConflict = it.vpnConflict && needsPermission)
        }
    }

    fun reportError(message: String) { mutableState.update { it.copy(error = message) } }
    fun reportVpnPermissionDenied() {
        val needsPermission = VpnService.prepare(context) != null
        mutableState.update { it.copy(vpnPermissionRequired = needsPermission, vpnConflict = true, connecting = false) }
    }
    fun clearError() { mutableState.update { it.copy(error = null) } }
    fun clearNotification() { mutableState.update { it.copy(notification = null) } }
    internal fun clearPendingVpnStart() {
        mutableState.update { it.copy(connecting = false, error = it.error ?: "VPN 正在关闭，请稍后重试。") }
    }

    fun startVpn() {
        refreshVpnPermission()
        if (state.value.vpnPermissionRequired || state.value.connecting || state.value.vpnRunning) return
        mutableState.update { it.copy(connecting = true, error = null) }
        try {
            ContextCompat.startForegroundService(context, Intent(context, SurgeVpnService::class.java)
                .setAction(SurgeVpnService.ACTION_START_VPN))
        } catch (_: RuntimeException) {
            mutableState.update { it.copy(connecting = false, error = "Android 拒绝启动 VPN 前台服务。") }
        }
    }

    fun stopVpn() {
        if (!state.value.vpnRunning && !state.value.connecting) return
        try {
            context.startService(Intent(context, SurgeVpnService::class.java).setAction(SurgeVpnService.ACTION_STOP_VPN))
        } catch (_: RuntimeException) {
            reportError("Android 拒绝向 VPN 服务发送停止命令。")
        }
    }

    internal suspend fun beginVpn(
        bridge: LibboxEngineBridge,
        vpn: AndroidVpnCallback,
        isClosing: () -> Boolean,
    ) = vpnLifecycle.withLock {
        try {
            if (isClosing()) return@withLock
            call {
                if (isClosing()) return@call
                if (attachedBridge === bridge) return@call
                check(attachedBridge == null) { "A previous VPN session is finishing." }
                attachedBridge = bridge
                attachBridges(vpn, bridge)
                if (getStatus().demoMode) setDemoMode(false)
                setTunEnabled(true)
                startEngine()
                refreshStatus(this)
            }
        } catch (error: Throwable) {
            withContext(NonCancellable + Dispatchers.IO) {
                if (attachedBridge === bridge) {
                    val active = checkNotNull(controller)
                    runCatching { active.stopEngine() }.onFailure { failure ->
                        error.addSuppressed(failure)
                        runCatching { bridge.stopBox() }.onFailure(error::addSuppressed)
                    }
                    attachedBridge = null
                    runCatching { active.detachBridges() }.onFailure(error::addSuppressed)
                    runCatching { active.setEventCallback(events) }.onFailure(error::addSuppressed)
                    runCatching { refreshStatus(active) }.onFailure(error::addSuppressed)
                }
            }
            throw error
        } finally {
            mutableState.update { it.copy(connecting = false) }
        }
    }

    internal suspend fun endVpn(
        bridge: LibboxEngineBridge,
        revoked: Boolean,
        stopMonitor: () -> Unit,
    ) = vpnLifecycle.withLock {
        withContext(Dispatchers.IO) {
            try {
                if (revoked) {
                    try {
                        bridge.stopBox()
                    } finally {
                        if (attachedBridge === bridge) controller?.notifyVpnRevoked("Android VPN permission revoked.")
                    }
                } else if (attachedBridge === bridge) {
                    controller?.stopEngine()
                }
            } finally {
                runCatching { stopMonitor() }
                if (attachedBridge === bridge) {
                    attachedBridge = null
                    controller?.let { active ->
                        active.detachBridges()
                        active.setEventCallback(events)
                        refreshStatus(active)
                    }
                }
                val needsPermission = VpnService.prepare(context) != null
                mutableState.update {
                    it.copy(connecting = false, vpnConflict = revoked || it.vpnConflict, vpnPermissionRequired = needsPermission)
                }
            }
        }
    }

    internal fun resetAfterNetworkChange(bridge: LibboxEngineBridge) {
        scope.launch(Dispatchers.IO) {
            vpnLifecycle.withLock {
                if (attachedBridge === bridge && bridge.isRunning()) {
                    try {
                        call { resetNetwork() }
                    } catch (error: Exception) {
                        if (error is CancellationException) throw error
                        reportError("VPN 网络切换后无法重置连接。")
                    }
                }
            }
        }
    }

    internal fun cleanUpDestroyedService(bridge: LibboxEngineBridge, stopMonitor: () -> Unit) {
        scope.launch {
            runCatching { endVpn(bridge, false, stopMonitor) }
                .onFailure { reportError("VPN 服务退出时未能完成清理。") }
        }
    }

    fun reportVpnStartFailure() {
        refreshVpnPermission()
        mutableState.update {
            it.copy(
                connecting = false,
                vpnConflict = state.value.vpnPermissionRequired,
                error = if (state.value.vpnPermissionRequired) "VPN 授权不可用，请检查系统 VPN 设置。"
                    else "VPN 启动失败，请检查配置和系统 VPN 设置。",
            )
        }
    }

    suspend fun cycleOutboundMode() = call {
        setOutboundMode(when (getStatus().outboundMode) {
            FfiOutboundMode.RULE -> FfiOutboundMode.GLOBAL
            FfiOutboundMode.GLOBAL -> FfiOutboundMode.DIRECT
            FfiOutboundMode.DIRECT -> FfiOutboundMode.RULE
        })
        refreshStatus(this)
    }

    suspend fun setOutboundMode(mode: FfiOutboundMode) = call {
        setOutboundMode(mode)
        refreshStatus(this)
    }

    suspend fun setDemoMode(enabled: Boolean) = vpnLifecycle.withLock {
        call {
            check(attachedBridge == null) { "请先停止 VPN。" }
            setDemoMode(enabled)
            refreshStatus(this)
        }
    }

    suspend fun selectPolicy(group: String, policy: String) = call {
        selectPolicy(group, policy)
        refreshPolicies(this)
    }

    suspend fun testGroupDelays(group: String) = call {
        testGroupDelays(group).also { refreshStatus(this) }
    }

    suspend fun testRule(input: FfiRuleEvalInput) = call { testRule(input) }
    suspend fun saveProfile(name: String, text: String) = call {
        saveAndApplyProfile(name, text).also { refreshProfile(this) }
    }

    suspend fun switchProfile(name: String) = call { switchProfile(name).also { refreshProfile(this) } }

    suspend fun applySgmodule(text: String, args: Map<String, String>) = call {
        applySgmodule(text, args).also { refreshProfile(this) }
    }

    suspend fun refreshExternalResources(kinds: List<String>? = null, id: String? = null) = call {
        refreshExternalResources(kinds, id, true).also { snapshot ->
            mutableState.update { it.copy(externalResources = snapshot) }
            refreshPolicies(this)
        }
    }

    suspend fun setMitmEnabled(enabled: Boolean) = call { setMitmEnabled(enabled); refreshStatus(this) }
    suspend fun generateMitmCa(reset: Boolean) = call { generateMitmCa(reset); refreshCa(this) }
    suspend fun recheckCa() = call { refreshCa(this) }
    suspend fun exportCaCertPem() = call { getMitmCaCertPem() }
    suspend fun getRequestHttpDetail(id: String) = call { getRequestHttpDetail(id) }
    suspend fun revealRequestHeader(id: String, phase: FfiHttpPhase, index: UInt) =
        call { revealRequestHeader(id, phase, index) }

    suspend fun closeConnection(id: String) = call { closeConnection(id); refreshStatus(this) }
    suspend fun clearRequests() = call { clearRequests(); refreshStatus(this) }
    suspend fun clearScriptLogs() = call { clearScriptLogs(); refreshScriptLogs(this) }

    suspend fun refreshPersistentStore() = call {
        val entries = listPersistentStore()
        mutableState.update { it.copy(persistentStore = entries) }
    }

    suspend fun deletePersistentStoreKey(key: String) = call { deletePersistentStoreKey(key); refreshPersistentStore() }
    suspend fun clearPersistentStore() = call { clearPersistentStore(); refreshPersistentStore() }

    suspend fun shutdown() = vpnLifecycle.withLock {
        check(attachedBridge == null) { "请先停止 VPN。" }
        initLock.withLock {
            withContext(Dispatchers.IO) {
                controller?.let { active ->
                    active.setEventCallback(null)
                    active.shutdown()
                    controller = null
                    active.close()
                }
            }
        }
    }

    companion object {
        @Volatile private var instance: SurgeRuntimeHolder? = null

        fun get(context: Context): SurgeRuntimeHolder = instance ?: synchronized(this) {
            instance ?: SurgeRuntimeHolder(context.applicationContext as Application).also { instance = it }
        }
    }
}
