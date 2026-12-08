package com.surge.android.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.surge.android.core.SurgeRuntimeHolder
import com.surge.android.core.formatBytes
import com.surge.android.core.formatDuration
import com.surge.android.ui.components.*
import com.surge.android.ui.theme.LocalSurgeColors
import com.surge.android.ui.theme.SurgeCodeStyle
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.json.JSONObject
import uniffi.surge_uniffi.*

private enum class DetailTab(val label: String) { OVERVIEW("概览"), HTTP("HTTP"), RULE("规则"), RAW("原始") }

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun RequestDetailBottomSheet(
    request: FfiTrackedRequestSummary, runtime: SurgeRuntimeHolder, dismiss: () -> Unit, ruleTest: () -> Unit,
) {
    val context = LocalContext.current
    val action = rememberSurgeAction(runtime)
    val snackbar = remember { SnackbarHostState() }
    val snackbarScope = rememberCoroutineScope()
    var tab by remember { mutableStateOf(DetailTab.OVERVIEW) }
    var detail by remember { mutableStateOf<FfiHttpInspectionDetail?>(null) }
    LaunchedEffect(request.id, request.httpMethod, request.httpStatusCode, request.isMitm) {
        try {
            detail = runtime.getRequestHttpDetail(request.id)
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            runtime.reportError("无法读取 HTTP 详情。")
        }
    }
    ModalBottomSheet(dismiss, containerColor = LocalSurgeColors.current.backdrop, tonalElevation = 0.dp) {
        Column(Modifier.fillMaxWidth().heightIn(max = 590.dp).padding(horizontal = 16.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(request.host, style = MaterialTheme.typography.titleLarge, maxLines = 2, overflow = TextOverflow.Ellipsis)
            SurgeSegmentedControl(DetailTab.entries, tab, DetailTab::label) { tab = it }
            key(tab) {
                Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    when (tab) {
                        DetailTab.OVERVIEW -> SurgeGroupedList {
                            SurgeRow("目标", "${request.host}:${request.port}", request.protocol)
                            SurgeDivider()
                            SurgeRow("应用", request.packageName ?: request.processName)
                            SurgeDivider()
                            SurgeRow("流量", "↓ ${formatBytes(request.downloadBytes)} · ↑ ${formatBytes(request.uploadBytes)}")
                            SurgeDivider()
                            SurgeRow("耗时", trailing = formatDuration(request.durationMs))
                            SurgeDivider()
                            SurgeRow("出站策略", trailing = request.policy)
                        }
                        DetailTab.HTTP -> detail?.let { HttpDetail(request.id, it, runtime) }
                            ?: SurgeEmptyState("暂无 HTTP 详情", "此连接的 HTTP 请求尚未记录，或应用未接受用户证书。")
                        DetailTab.RULE -> SurgeCard {
                            Text(request.ruleSummary.ifBlank { "无规则记录" }, style = SurgeCodeStyle)
                            SecondaryText(listOfNotNull(request.ruleLine?.let { "第 $it 行" },
                                request.ruleSource.takeIf(String::isNotBlank)).joinToString(" · "))
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                request.policyChain.forEach { SurgeTag(it) }
                            }
                        }
                        DetailTab.RAW -> {
                            val json = JSONObject().apply {
                                put("id", request.id)
                                put("host", request.host)
                                put("port", request.port.toInt())
                                put("status", request.status.name)
                                put("packageName", request.packageName)
                                put("method", detail?.method)
                                put("url", detail?.sanitizedUrl)
                                put("httpStatus", detail?.statusCode?.toInt())
                            }.toString(2)
                            SurgeCard {
                                Text(json, style = SurgeCodeStyle)
                                SurgeButton("复制脱敏记录") {
                                    context.getSystemService(ClipboardManager::class.java)
                                        .setPrimaryClip(ClipData.newPlainText("Surge 请求", json))
                                    snackbarScope.launch { snackbar.showSnackbar("已复制脱敏记录") }
                                }
                            }
                        }
                    }
                }
            }
            TextButton(ruleTest, Modifier.fillMaxWidth()) { Text("在规则测试器中检查") }
            if (request.status == FfiRequestStatus.ACTIVE) {
                TextButton({
                    action("断开连接失败。") { runtime.closeConnection(request.id); dismiss() }
                }, Modifier.fillMaxWidth()) {
                    Text("断开此连接", color = LocalSurgeColors.current.red)
                }
            }
            SurgeSnackbarHost(snackbar)
        }
    }
}

private data class HeaderKey(val phase: FfiHttpPhase, val index: UInt)
private data class RevealedHeader(val key: HeaderKey, val value: String, val seconds: Int)

@Composable
private fun HttpDetail(requestId: String, detail: FfiHttpInspectionDetail, runtime: SurgeRuntimeHolder) {
    val scope = rememberCoroutineScope()
    var revealed by remember { mutableStateOf<RevealedHeader?>(null) }
    var expiry by remember { mutableStateOf<Job?>(null) }
    val clear = { expiry?.cancel(); expiry = null; revealed = null }
    DisposableEffect(requestId) { onDispose { clear() } }
    LifecycleEventEffect(Lifecycle.Event.ON_PAUSE) { clear() }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { clear() }

    fun reveal(key: HeaderKey) {
        val previous = revealed?.key
        clear()
        if (previous == key) return
        expiry = scope.launch {
            try {
                val value = runtime.revealRequestHeader(requestId, key.phase, key.index)
                for (remaining in 15 downTo 1) {
                    revealed = RevealedHeader(key, value, remaining)
                    delay(1_000)
                }
                revealed = null
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                runtime.reportError("无法显示此标头。")
            }
        }
    }

    SurgeCard {
        Text("${detail.method} ${detail.sanitizedPath}", style = SurgeCodeStyle)
        SecondaryText(listOfNotNull(detail.protocolVersion, detail.statusCode?.toString(), detail.contentType).joinToString(" · "))
    }
    listOf(FfiHttpPhase.REQUEST to detail.requestHeaders, FfiHttpPhase.RESPONSE to detail.responseHeaders)
        .forEach { (phase, headers) ->
            if (headers.isNotEmpty()) SurgeSection(if (phase == FfiHttpPhase.REQUEST) "请求头" else "响应头") {
                SurgeGroupedList {
                    headers.forEachIndexed { position, header ->
                        if (position > 0) SurgeDivider()
                        val key = HeaderKey(phase, header.index)
                        val visible = revealed?.takeIf { it.key == key }
                        Row(Modifier.fillMaxWidth().padding(start = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f).padding(vertical = 8.dp)) {
                                Text(header.name, style = MaterialTheme.typography.titleSmall)
                                Text(if (!header.redacted) header.value else visible?.value ?: "••••••••", style = SurgeCodeStyle)
                                if (visible != null) SecondaryText("${visible.seconds} 秒后隐藏")
                            }
                            if (header.redacted) IconButton({ reveal(key) }) {
                                Icon(if (visible == null) Icons.Filled.Visibility else Icons.Filled.VisibilityOff,
                                    if (visible == null) "显示标头 15 秒" else "隐藏标头")
                            }
                        }
                    }
                }
            }
        }
    if (detail.pipeline.isNotEmpty()) SurgeSection("处理过程") {
        SurgeGroupedList {
            detail.pipeline.forEachIndexed { index, step ->
                if (index > 0) SurgeDivider()
                SurgeRow(step.name, step.summary, formatDuration(step.durationMs))
            }
        }
    }
}
