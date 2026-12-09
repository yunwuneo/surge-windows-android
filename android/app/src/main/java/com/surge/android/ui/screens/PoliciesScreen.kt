package com.surge.android.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.surge.android.core.SurgeRuntimeHolder
import com.surge.android.core.SurgeUiState
import com.surge.android.ui.components.*

@Composable
fun PoliciesScreen(state: SurgeUiState, runtime: SurgeRuntimeHolder) {
    val action = rememberSurgeAction(runtime)
    val resources = state.externalResources?.items.orEmpty()
    val tested = remember(state.profile?.profileRevision) { mutableStateMapOf<String, Map<String, ULong?>>() }
    val testing = remember { mutableStateListOf<String>() }
    val refreshingGroups = remember { mutableStateListOf<String>() }
    var showNodes by rememberSaveable { mutableStateOf(false) }
    var refreshing by remember { mutableStateOf(false) }

    LazyColumn(contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        item {
            SurgeButton(if (refreshing) "正在更新" else "更新全部订阅", !refreshing) {
                refreshing = true
                action("更新订阅失败。") {
                    try { runtime.refreshExternalResources(listOf("policy-path")) } finally { refreshing = false }
                }
            }
        }
        if (state.groups.none { !it.hidden }) item { SurgeEmptyState("暂无可见策略组") }
        items(state.groups.filterNot { it.hidden }, key = { it.name }) { group ->
            val resource = resources.firstOrNull { it.kind == "policy-path" && group.name in it.associatedGroups }
            SurgeSection(group.name, action = {
                if (resource != null) {
                    val refreshingGroup = group.name in refreshingGroups
                    TextButton(onClick = {
                        refreshingGroups.add(group.name)
                        action("刷新订阅失败。") {
                            try {
                                runtime.refreshExternalResources(id = resource.id)
                            } finally {
                                refreshingGroups.remove(group.name)
                            }
                        }
                    }, enabled = !refreshingGroup) {
                        if (refreshingGroup) {
                            CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.width(6.dp))
                        }
                        Text(if (refreshingGroup) "刷新中" else "刷新")
                    }
                }
                TextButton(onClick = {
                    testing.add(group.name)
                    action("节点测速失败。") {
                        try { tested[group.name] = runtime.testGroupDelays(group.name) } finally { testing.remove(group.name) }
                    }
                }, enabled = group.name !in testing) { Text(if (group.name in testing) "测速中" else "测速") }
            }) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    SurgeTag(group.kind)
                    if (group.policyPath != null) {
                        SecondaryText(listOfNotNull(resource?.displayLabel ?: "订阅", resource?.status, resource?.lastError)
                            .joinToString(" · "))
                    }
                    val delays = state.telemetry?.nodeDelaysMs.orEmpty() + tested[group.name].orEmpty()
                    group.proxies.chunked(2).forEach { policies ->
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            policies.forEach { policy ->
                                PolicyTile(policy, policy == group.selectedPolicy, delays[policy], delays.containsKey(policy),
                                    Modifier.weight(1f)) {
                                    action("选择策略失败。") { runtime.selectPolicy(group.name, policy) }
                                }
                            }
                            if (policies.size == 1) Spacer(Modifier.weight(1f))
                        }
                    }
                }
            }
        }
        item {
            SurgeGroupedList {
                SurgeRow("节点清单", trailing = if (showNodes) "收起" else "${state.nodes.size} 个") { showNodes = !showNodes }
                if (showNodes) state.nodes.forEach { node ->
                    SurgeDivider()
                    val address = when {
                        node.server.isBlank() -> "—"
                        node.port.toInt() == 0 -> node.server
                        ':' in node.server && !node.server.startsWith("[") -> "[${node.server}]:${node.port}"
                        else -> "${node.server}:${node.port}"
                    }
                    SurgeRow(node.name, address, node.protocol)
                }
            }
        }
    }
}
