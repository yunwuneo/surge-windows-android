package com.surge.android.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.surge.android.core.*
import com.surge.android.ui.components.*
import com.surge.android.ui.theme.LocalSurgeColors
import uniffi.surge_uniffi.FfiOutboundMode
import uniffi.surge_uniffi.FfiTrackedRequestSummary

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun OverviewScreen(
    state: SurgeUiState,
    runtime: SurgeRuntimeHolder,
    toggleVpn: () -> Unit,
    showRequests: (String) -> Unit,
    showMitm: () -> Unit,
    notificationPermissionMissing: Boolean,
    requestNotifications: () -> Unit,
) {
    val action = rememberSurgeAction(runtime)
    val colors = LocalSurgeColors.current
    var profilesOpen by remember { mutableStateOf(false) }
    var expanded by remember { mutableStateOf<String?>(null) }
    val snapshot = state.telemetry
    val requests = snapshot?.requests.orEmpty()
    val apps = remember(requests) {
        requests.groupBy { it.packageName ?: "未知应用" }.entries
            .sortedByDescending { (_, items) -> items.totalBytes() }.take(8)
    }
    val policies = remember(requests) {
        requests.groupingBy { it.policy }.eachCount().entries.sortedByDescending { it.value }.take(5)
    }

    LazyColumn(
        contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        if (notificationPermissionMissing) item {
            SurgeBanner("允许通知后可在通知栏查看流量和控制 VPN。") {
                TextButton(requestNotifications) { Text("允许") }
            }
        }
        item {
            SurgeCard {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SurgeStatusDot(state.vpnRunning)
                    Text(when {
                        state.connecting -> "正在连接"
                        state.vpnRunning -> "VPN 已连接"
                        state.status?.demoMode == true -> "演示模式"
                        else -> "VPN 已停止"
                    }, Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
                    SurgeButton(if (state.vpnRunning) "停止" else "启动", !state.connecting && !state.loading,
                        primary = !state.vpnRunning, action = toggleVpn)
                }
                OutboundModeControl(state.status?.outboundMode ?: FfiOutboundMode.RULE) { mode ->
                    action("切换出站模式失败。") { runtime.setOutboundMode(mode) }
                }
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    SurgeMetric("下载", formatRate(snapshot?.downloadBps ?: 0UL), colors.download, Modifier.weight(1f))
                    SurgeMetric("上传", formatRate(snapshot?.uploadBps ?: 0UL), colors.upload, Modifier.weight(1f))
                }
                SecondaryText("累计 ↓ ${formatBytes(snapshot?.totalDownloadBytes ?: 0UL)} · ↑ ${formatBytes(snapshot?.totalUploadBytes ?: 0UL)}")
            }
        }
        item {
            SurgeSection("吞吐量") {
                SurgeCard { ThroughputAreaChart(snapshot?.history.orEmpty()) }
            }
        }
        item {
            SurgeSection("应用流量") {
                if (apps.isEmpty()) SurgeEmptyState("暂无应用流量", "建立连接后显示按应用包名汇总的流量。")
                else SurgeGroupedList {
                    apps.forEachIndexed { index, (pkg, items) ->
                        if (index > 0) SurgeDivider()
                        val open = expanded == pkg
                        SurgeRow(pkg, "${items.size} 条请求", formatBytes(items.totalBytes()),
                            trailingIcon = if (open) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                            trailingIconLabel = if (open) "收起主机" else "展开主机") {
                            expanded = if (expanded == pkg) null else pkg
                        }
                        if (open) {
                            items.groupBy { it.host }.entries.sortedByDescending { it.value.totalBytes() }.take(8)
                                .forEach { (host, hostRequests) ->
                                    SurgeDivider()
                                    SurgeRow(host, trailing = formatBytes(hostRequests.totalBytes()), startIndent = 18.dp) {
                                        showRequests(host)
                                    }
                                }
                        }
                    }
                }
            }
        }
        item {
            SurgeSection("运行状态") {
                SurgeGroupedList {
                    SurgeRow("TUN", trailing = if (state.vpnRunning) "运行中" else "停止")
                    SurgeDivider()
                    SurgeRow("HTTP 代理", trailing = if (state.vpnRunning && android.os.Build.VERSION.SDK_INT >= 29) {
                        state.status?.mixedListen
                    } else "停用")
                    SurgeDivider()
                    SurgeRow("HTTPS MITM", trailing = if (state.status?.mitm?.active == true) "启用" else "停用", onClick = showMitm)
                    SurgeDivider()
                    SurgeRow("当前配置", trailing = state.status?.activeProfileName ?: "—") { profilesOpen = true }
                    SurgeDivider()
                    val available = state.externalResources?.summary
                    SurgeRow("外部资源", trailing = if (available == null) "—" else "${available.total} 项 · ${available.errorCount} 错误")
                }
            }
        }
        item {
            SurgeSection("出站策略分布") {
                if (policies.isEmpty()) SurgeEmptyState("暂无策略使用记录")
                else SurgeCard {
                    policies.forEach { (policy, count) ->
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            SurgeTag(policy)
                            SecondaryText("$count 条请求")
                        }
                        LinearProgressIndicator(
                            progress = { count.toFloat() / requests.size }, modifier = Modifier.fillMaxWidth(),
                            color = if (isRejectPolicy(policy)) colors.red else colors.accent, trackColor = colors.control,
                            drawStopIndicator = {}, gapSize = 0.dp,
                        )
                    }
                }
            }
        }
    }

    if (profilesOpen) {
        ModalBottomSheet({ profilesOpen = false }, containerColor = colors.backdrop, tonalElevation = 0.dp) {
            SurgeCard(Modifier.padding(horizontal = 16.dp, vertical = 10.dp)) {
                Text("切换配置", style = MaterialTheme.typography.titleLarge)
                LazyColumn(Modifier.heightIn(max = 480.dp)) {
                    items(state.profiles) { name ->
                        SurgeRow(name, trailing = "当前".takeIf { name == state.profile?.name }) {
                            action("切换配置失败。") { runtime.switchProfile(name); profilesOpen = false }
                        }
                    }
                }
            }
        }
    }
}

private fun List<FfiTrackedRequestSummary>.totalBytes(): ULong =
    fold(0UL) { total, request -> total + request.downloadBytes + request.uploadBytes }
