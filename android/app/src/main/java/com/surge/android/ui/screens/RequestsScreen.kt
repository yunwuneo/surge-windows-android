package com.surge.android.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.surge.android.core.SurgeRuntimeHolder
import com.surge.android.core.SurgeUiState
import com.surge.android.core.formatBytes
import com.surge.android.core.formatDuration
import com.surge.android.ui.components.*
import com.surge.android.ui.theme.LocalSurgeColors
import uniffi.surge_uniffi.FfiRequestStatus
import uniffi.surge_uniffi.FfiTrackedRequestSummary

private enum class RequestFilter(val label: String) {
    ALL("全部"), ACTIVE("活跃"), COMPLETE("已完成"), REJECTED("已拦截"), DECRYPTED("已解密"),
}

@Composable
fun RequestsScreen(
    state: SurgeUiState, runtime: SurgeRuntimeHolder, initialQuery: String, selectedId: String?,
    onRuleTest: (FfiTrackedRequestSummary) -> Unit,
) {
    var query by rememberSaveable(initialQuery) { mutableStateOf(initialQuery) }
    var filter by rememberSaveable { mutableStateOf(RequestFilter.ALL) }
    var detailId by rememberSaveable(selectedId) { mutableStateOf(selectedId) }
    val action = rememberSurgeAction(runtime)
    val feedback = LocalSurgeFeedback.current
    val all = state.telemetry?.requests.orEmpty()
    val showDecrypted = state.status?.mitm?.active == true || all.any { it.isMitm }
    val effectiveFilter = filter.takeIf { it != RequestFilter.DECRYPTED || showDecrypted } ?: RequestFilter.ALL
    LaunchedEffect(effectiveFilter) { filter = effectiveFilter }
    val shown = remember(all, effectiveFilter, query) {
        all.asSequence().filter { request ->
            when (effectiveFilter) {
                RequestFilter.ALL -> true
                RequestFilter.ACTIVE -> request.status == FfiRequestStatus.ACTIVE
                RequestFilter.COMPLETE -> request.status == FfiRequestStatus.COMPLETED
                RequestFilter.REJECTED -> request.status == FfiRequestStatus.REJECTED
                RequestFilter.DECRYPTED -> request.isMitm
            }
        }.filter { request ->
            query.isBlank() || listOfNotNull(request.host, request.packageName, request.policy, request.httpPathPreview)
                .any { it.contains(query.trim(), ignoreCase = true) }
        }.sortedByDescending { it.startedAtMs }.toList()
    }

    Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        SurgeSearchField(query, { query = it }, "搜索主机、应用或策略")
        LazyRow(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
            items(RequestFilter.entries.filter { showDecrypted || it != RequestFilter.DECRYPTED }) { item ->
                FilterChip(effectiveFilter == item, { filter = item }, { Text(item.label) })
            }
        }
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            SecondaryText("${shown.size} 条请求", Modifier.weight(1f))
            TextButton(onClick = { action("清空请求失败。") { runtime.clearRequests() } }, enabled = all.isNotEmpty()) { Text("清空") }
        }
        LazyColumn(contentPadding = PaddingValues(bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (shown.isEmpty()) item { SurgeEmptyState("暂无匹配请求") }
            items(shown, key = { it.id }) { request ->
                RequestRow(request) { detailId = request.id }
            }
        }
    }

    val request = all.firstOrNull { it.id == detailId }
    LaunchedEffect(detailId, request?.id, state.loading) {
        if (detailId != null && request == null && !state.loading) {
            detailId = null
            feedback("该请求已从记录中移除。")
        }
    }
    if (request != null) key(request.id) {
        RequestDetailBottomSheet(request, runtime, { detailId = null }) {
            detailId = null
            onRuleTest(request)
        }
    }
}

@Composable
private fun RequestRow(request: FfiTrackedRequestSummary, onClick: () -> Unit) {
    val colors = LocalSurgeColors.current
    Surface(onClick = onClick, modifier = Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.medium,
        color = colors.surface, tonalElevation = 0.dp) {
        Row(Modifier.heightIn(min = 58.dp).padding(9.dp), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SurgeStatusDot(request.status == FfiRequestStatus.ACTIVE,
                when (request.status) {
                    FfiRequestStatus.ACTIVE -> colors.green
                    FfiRequestStatus.REJECTED -> colors.red
                    FfiRequestStatus.COMPLETED -> colors.secondary
                })
            Column(Modifier.weight(1f)) {
                Text(request.host, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                SecondaryText(listOfNotNull(request.packageName, request.httpMethod ?: request.protocol,
                    request.httpStatusCode?.toString(), formatDuration(request.durationMs)).joinToString(" · "))
            }
            Column(horizontalAlignment = Alignment.End) {
                SurgeTag(request.policy)
                SecondaryText(formatBytes(request.downloadBytes + request.uploadBytes))
            }
        }
    }
}
