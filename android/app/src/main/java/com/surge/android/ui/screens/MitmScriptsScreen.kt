package com.surge.android.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.surge.android.core.*
import com.surge.android.ui.components.*
import com.surge.android.ui.theme.LocalSurgeColors
import com.surge.android.ui.theme.SurgeCodeStyle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.surge_uniffi.FfiCaTrustStatus
import uniffi.surge_uniffi.FfiRewriteItem
import uniffi.surge_uniffi.FfiScriptLogEntry

private enum class MitmTab(val label: String) {
    CA("证书"), REWRITE("重写"), SCRIPTS("脚本"), LOGS("日志"),
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun MitmScriptsScreen(state: SurgeUiState, runtime: SurgeRuntimeHolder, showRequest: (String) -> Unit) {
    val context = LocalContext.current
    val action = rememberSurgeAction(runtime)
    val feedback = LocalSurgeFeedback.current
    var tab by rememberSaveable { mutableStateOf(MitmTab.CA) }
    var hostQuery by rememberSaveable { mutableStateOf("") }
    var logQuery by rememberSaveable { mutableStateOf("") }
    var logOutcome by rememberSaveable { mutableStateOf("") }
    var pausedLogs by remember { mutableStateOf<List<FfiScriptLogEntry>?>(null) }
    var expandedLog by rememberSaveable { mutableStateOf<String?>(null) }
    var showStore by rememberSaveable { mutableStateOf(false) }
    var resetCa by remember { mutableStateOf(false) }
    var clearStore by remember { mutableStateOf(false) }
    var exportMessage by remember { mutableStateOf<String?>(null) }
    val ca = state.ca
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { action("无法检查证书信任状态。") { runtime.recheckCa() } }
    LaunchedEffect(showStore) {
        if (showStore) action("无法读取持久化存储。") { runtime.refreshPersistentStore() }
    }
    Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        SurgeSegmentedControl(MitmTab.entries, tab, MitmTab::label) { tab = it }
        LazyColumn(contentPadding = PaddingValues(bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            when (tab) {
                MitmTab.CA -> {
                    item {
                        SurgeSection("HTTPS MITM", action = {
                            Switch(state.status?.mitm?.enabled == true, onCheckedChange = { enabled ->
                                action("无法更改 MITM 状态。") { runtime.setMitmEnabled(enabled) }
                            })
                        }) {
                            SurgeCard {
                                Text("安装 Android CA 证书", style = MaterialTheme.typography.titleMedium)
                                SecondaryText("1. 生成并导出 Surge 根证书。")
                                SecondaryText("2. 打开安全设置，在凭据设置中选择安装 CA 证书。")
                                SecondaryText("3. 返回 Surge，重新检测信任状态。")
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    if (ca?.exists != true) {
                                        SurgeButton("生成证书", primary = true) {
                                            action("生成 CA 失败。") { runtime.generateMitmCa(false) }
                                        }
                                    }
                                    SurgeButton("导出 .crt", ca?.exists == true) {
                                        action("无法导出证书。") {
                                            val pem = runtime.exportCaCertPem()
                                            exportMessage = withContext(Dispatchers.IO) {
                                                AndroidCaTrustHelper.exportCaToDownloads(context, pem).getOrThrow()
                                            }
                                        }
                                    }
                                    SurgeButton("分享 .pem", ca?.exists == true) {
                                        action("无法分享证书。") {
                                            val pem = runtime.exportCaCertPem()
                                            val intent = withContext(Dispatchers.IO) {
                                                AndroidCaTrustHelper.shareCaPem(context, pem, "${context.packageName}.files").getOrThrow()
                                            }
                                            context.startActivity(Intent.createChooser(intent, "分享 Surge 根证书"))
                                        }
                                    }
                                    SurgeButton("系统安全设置") {
                                        action("无法打开系统安全设置。") { context.startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) }
                                    }
                                    SurgeButton("重新检测") { action("检测 CA 失败。") { runtime.recheckCa() } }
                                }
                                exportMessage?.let { SecondaryText("已保存到 $it") }
                            }
                        }
                    }
                    item {
                        SurgeSection("根证书") {
                            SurgeCard {
                                val trust = when (ca?.trustStatus) {
                                    FfiCaTrustStatus.TRUSTED -> "系统已信任"
                                    FfiCaTrustStatus.EXPIRED -> "已过期"
                                    FfiCaTrustStatus.UNTRUSTED, FfiCaTrustStatus.MANUAL_REQUIRED -> "等待手动安装"
                                    FfiCaTrustStatus.MISSING, null -> "未生成"
                                }
                                Text(trust, style = MaterialTheme.typography.titleSmall)
                                ca?.sha256Fingerprint?.let { fingerprint ->
                                    SecondaryText("SHA-256")
                                    Text(fingerprint, style = SurgeCodeStyle)
                                    SurgeButton("复制指纹") {
                                        context.getSystemService(ClipboardManager::class.java)
                                            .setPrimaryClip(ClipData.newPlainText("SHA-256", fingerprint))
                                        feedback("已复制指纹")
                                    }
                                    SurgeButton("重置 CA") { resetCa = true }
                                }
                            }
                        }
                    }
                    item {
                        SurgeSection("MITM 主机名") {
                            SurgeSearchField(hostQuery, { hostQuery = it }, "筛选主机名")
                        }
                    }
                    val hosts = state.profile?.mitm?.hostnames.orEmpty().filter { it.contains(hostQuery, true) }
                    if (hosts.isEmpty()) item { SurgeEmptyState("暂无匹配主机名") }
                    items(hosts) { host -> SurgeGroupedList { SurgeRow(host) } }
                }
                MitmTab.REWRITE -> {
                    val rewrites = state.profile?.rewrites.orEmpty()
                    if (rewrites.isEmpty()) item { SurgeEmptyState("当前配置无重写或映射") }
                    items(rewrites) { rewrite ->
                        SurgeGroupedList {
                            when (rewrite) {
                                is FfiRewriteItem.Url -> SurgeRow(rewrite.pattern, "第 ${rewrite.lineNumber} 行 · ${rewrite.source}", rewrite.mode)
                                is FfiRewriteItem.Header -> SurgeRow(rewrite.pattern, "第 ${rewrite.lineNumber} 行 · ${rewrite.source}", rewrite.action)
                                is FfiRewriteItem.MapLocal -> SurgeRow(rewrite.pattern, "第 ${rewrite.lineNumber} 行 · ${rewrite.source}", "Map Local")
                            }
                        }
                    }
                }
                MitmTab.SCRIPTS -> {
                    val scripts = state.profile?.scripts.orEmpty()
                    if (scripts.isEmpty()) item { SurgeEmptyState("当前配置无脚本") }
                    items(scripts, key = { it.name }) { script ->
                        SurgeGroupedList {
                            SurgeRow(script.name, listOfNotNull(script.scriptType, script.pattern).joinToString(" · "),
                                if (script.enabled) "已启用" else "已禁用")
                        }
                    }
                    item {
                        SurgeGroupedList {
                            SurgeRow("持久化存储", trailing = if (showStore) "收起" else "展开") { showStore = !showStore }
                        }
                    }
                    if (showStore) {
                        item {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                SurgeButton("清空存储", state.persistentStore.isNotEmpty()) { clearStore = true }
                                if (state.persistentStore.isEmpty()) SurgeEmptyState("存储为空")
                            }
                        }
                        items(state.persistentStore, key = { it.key }) { entry ->
                            SurgeCard {
                                Text(entry.key, style = SurgeCodeStyle)
                                SecondaryText("${entry.valuePreview} · ${formatBytes(entry.valueBytes)}")
                                SurgeButton("删除") {
                                    action("删除键失败。") { runtime.deletePersistentStoreKey(entry.key) }
                                }
                            }
                        }
                    }
                }
                MitmTab.LOGS -> {
                    item {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            SurgeSearchField(logQuery, { logQuery = it }, "筛选脚本名或请求")
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                SurgeButton(if (pausedLogs == null) "暂停" else "继续") {
                                    pausedLogs = if (pausedLogs == null) state.scriptLogs else null
                                }
                                SurgeButton("清空", state.scriptLogs.isNotEmpty()) {
                                    action("清空日志失败。") {
                                        runtime.clearScriptLogs()
                                        if (pausedLogs != null) pausedLogs = emptyList()
                                    }
                                }
                            }
                            val outcomes = (pausedLogs ?: state.scriptLogs).map { it.outcome }.distinct()
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilterChip(logOutcome.isEmpty(), { logOutcome = "" }, { Text("全部结果") })
                                outcomes.forEach { outcome ->
                                    FilterChip(logOutcome == outcome, { logOutcome = outcome }, { Text(outcome) })
                                }
                            }
                        }
                    }
                    val logs = (pausedLogs ?: state.scriptLogs).filter {
                        (logOutcome.isEmpty() || it.outcome == logOutcome) &&
                            (it.scriptName.contains(logQuery, true) || it.sanitizedUrl?.contains(logQuery, true) == true)
                    }
                    if (logs.isEmpty()) item { SurgeEmptyState("暂无匹配脚本日志") }
                    items(logs, key = { it.id }) { log ->
                        SurgeGroupedList {
                            SurgeRow(log.scriptName, "${log.hook} · ${formatRelativeTime(log.timestampMs)}", log.outcome) {
                                expandedLog = if (expandedLog == log.id) null else log.id
                            }
                            if (expandedLog == log.id) {
                                SurgeDivider()
                                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    SecondaryText(listOfNotNull(log.sanitizedUrl, formatDuration(log.durationMs)).joinToString(" · "))
                                    log.modificationSummary?.let { SecondaryText(it) }
                                    log.errorMessage?.let { Text(it, color = LocalSurgeColors.current.red) }
                                    log.consoleLines.forEach { Text(it, style = SurgeCodeStyle) }
                                    log.requestId?.let { id -> SurgeButton("定位请求") { showRequest(id) } }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if (resetCa) {
        AlertDialog(onDismissRequest = { resetCa = false }, title = { Text("重置根证书？") },
            text = { Text("生成新证书后需要在 Android 中重新安装。") },
            confirmButton = {
                TextButton({
                    resetCa = false
                    action("重置 CA 失败。") { runtime.generateMitmCa(true); exportMessage = null }
                }) { Text("重置") }
            }, dismissButton = { TextButton({ resetCa = false }) { Text("取消") } })
    }
    if (clearStore) {
        AlertDialog(onDismissRequest = { clearStore = false }, title = { Text("清空脚本持久化存储？") },
            confirmButton = {
                TextButton({
                    clearStore = false
                    action("清空存储失败。") { runtime.clearPersistentStore() }
                }) { Text("清空") }
            }, dismissButton = { TextButton({ clearStore = false }) { Text("取消") } })
    }
}
