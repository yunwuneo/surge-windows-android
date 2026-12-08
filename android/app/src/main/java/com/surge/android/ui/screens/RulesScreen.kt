package com.surge.android.ui.screens

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.surge.android.core.SurgeRuntimeHolder
import com.surge.android.core.SurgeUiState
import com.surge.android.ui.components.*
import com.surge.android.ui.theme.LocalSurgeColors
import com.surge.android.ui.theme.SurgeCodeStyle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.surge_uniffi.FfiRuleEvalInput
import uniffi.surge_uniffi.FfiRuleItem
import uniffi.surge_uniffi.FfiRuleTraceResult

data class RuleSeed(val target: String = "", val packageName: String = "", val port: UShort? = null, val protocol: String? = null) {
    companion object {
        val Saver = listSaver<RuleSeed, Any>(
            save = { listOf(it.target, it.packageName, it.port?.toInt() ?: -1, it.protocol.orEmpty()) },
            restore = {
                RuleSeed(it[0] as String, it[1] as String, (it[2] as Int).takeIf { port -> port >= 0 }?.toUShort(),
                    (it[3] as String).ifEmpty { null })
            },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun RulesScreen(state: SurgeUiState, runtime: SurgeRuntimeHolder, seed: RuleSeed, seedId: Int, showRequests: (String) -> Unit) {
    val action = rememberSurgeAction(runtime)
    val feedback = LocalSurgeFeedback.current
    var target by rememberSaveable { mutableStateOf("") }
    var ip by rememberSaveable { mutableStateOf("") }
    var pkg by rememberSaveable { mutableStateOf("") }
    var consumedSeedId by rememberSaveable { mutableIntStateOf(0) }
    var query by rememberSaveable { mutableStateOf("") }
    var picker by remember { mutableStateOf(false) }
    var openRulesets by rememberSaveable { mutableStateOf(false) }
    var selectedRule by remember { mutableStateOf<FfiRuleItem?>(null) }
    var result by remember { mutableStateOf<FfiRuleTraceResult?>(null) }
    fun test(input: String = target, app: String = pkg, address: String = ip) {
        if (input.isBlank()) return
        action("规则测试失败，请检查地址和 Android 包名。") {
            result = runtime.testRule(FfiRuleEvalInput(
                urlOrHost = input.trim(), resolvedIp = address.trim().ifEmpty { null },
                destPort = seed.port.takeIf { input == seed.target }, protocol = seed.protocol.takeIf { input == seed.target },
                processName = null, processPath = null, packageName = app.trim().ifEmpty { null }, srcIp = null,
            ))
        }
    }
    LaunchedEffect(seedId) {
        if (seedId != consumedSeedId) {
            consumedSeedId = seedId
            target = seed.target
            pkg = seed.packageName
            ip = ""
            result = null
            test()
        }
    }

    val rules = state.profile?.rules.orEmpty()
    val filtered = remember(rules, query) { rules.filter { query.isBlank() || it.raw.contains(query.trim(), true) } }
    val resources = state.externalResources?.items.orEmpty().filter { it.kind == "rule-set" || it.kind == "domain-set" }

    LazyColumn(Modifier.imePadding(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            SurgeSection("规则测试器") {
                SurgeCard {
                    OutlinedTextField(target, { target = it }, Modifier.fillMaxWidth(), singleLine = true,
                        label = { Text("URL、域名或 IP") })
                    OutlinedTextField(pkg, { pkg = it }, Modifier.fillMaxWidth(), singleLine = true,
                        label = { Text("Android 应用包名（PACKAGE-NAME）") })
                    OutlinedTextField(ip, { ip = it }, Modifier.fillMaxWidth(), singleLine = true,
                        label = { Text("解析 IP（可选）") })
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        SurgeButton("选择应用") { picker = true }
                        SurgeButton("测试规则", target.isNotBlank(), primary = true) { test() }
                    }
                    result?.let { trace ->
                        HorizontalDivider()
                        Text(trace.finalLeafPolicy, style = MaterialTheme.typography.titleMedium)
                        trace.matchedRule?.let { rule ->
                            Text(rule.raw, style = SurgeCodeStyle)
                            SecondaryText("第 ${rule.lineNumber} 行 · ${rule.source}")
                        }
                        SecondaryText(listOfNotNull(trace.normalizedDomain, trace.normalizedIp, "${trace.elapsedMicros} µs").joinToString(" · "))
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(5.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            trace.policyChain.forEach { SurgeTag(it) }
                        }
                        trace.notes.forEach { SecondaryText(it) }
                    }
                }
            }
        }
        item {
            SurgeGroupedList {
                SurgeRow("远程规则集", trailing = if (openRulesets) "收起" else "${resources.size} 项") {
                    openRulesets = !openRulesets
                }
            }
        }
        if (openRulesets) items(resources, key = { it.id }) { item ->
            ExternalResourceCard(item) { action("刷新规则集失败。") { runtime.refreshExternalResources(id = item.id) } }
        }
        item {
            SurgeSection("生效规则") {
                SurgeSearchField(query, { query = it }, "搜索规则")
            }
        }
        if (filtered.isEmpty()) item { SurgeEmptyState("暂无匹配规则") }
        items(filtered, key = { it.id.toString() }) { rule ->
            SurgeGroupedList {
                SurgeRow(rule.raw, "第 ${rule.lineNumber} 行 · ${rule.source}", rule.policy) { selectedRule = rule }
            }
        }
    }
    if (picker) AppPickerBottomSheet({ picker = false }) { name -> pkg = name; picker = false }

    selectedRule?.let { rule ->
        ModalBottomSheet({ selectedRule = null }, containerColor = LocalSurgeColors.current.backdrop, tonalElevation = 0.dp) {
            SurgeCard(Modifier.padding(horizontal = 16.dp, vertical = 10.dp)) {
                Text(rule.raw, style = SurgeCodeStyle)
                SecondaryText("第 ${rule.lineNumber} 行 · ${rule.source}")
                when (rule.kind.uppercase()) {
                    "PACKAGE-NAME" -> SurgeButton("按该应用测试") {
                        pkg = rule.pattern
                        selectedRule = null
                        if (target.isBlank()) feedback("请输入 URL、域名或 IP 后测试。") else test(app = pkg)
                    }
                    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6" -> {
                        SurgeButton("带入规则测试器") {
                            target = rule.pattern.substringBefore('/')
                            selectedRule = null
                            test(input = target)
                        }
                        SurgeButton("按目标筛选请求") {
                            selectedRule = null
                            showRequests(rule.pattern.substringBefore('/'))
                        }
                    }
                    else -> SurgeButton("完成") { selectedRule = null }
                }
            }
        }
    }
}

private data class InstalledApp(val label: String, val pkg: String)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppPickerBottomSheet(dismiss: () -> Unit, onSelect: (String) -> Unit) {
    val context = LocalContext.current
    var query by remember { mutableStateOf("") }
    var apps by remember(context) { mutableStateOf<List<InstalledApp>?>(null) }
    LaunchedEffect(context) {
        apps = withContext(Dispatchers.IO) { installedApps(context) }
    }
    ModalBottomSheet(dismiss, containerColor = LocalSurgeColors.current.backdrop, tonalElevation = 0.dp,
        contentWindowInsets = { WindowInsets.navigationBars },
    ) {
        SurgeCard(Modifier.fillMaxWidth().imePadding().heightIn(max = 560.dp).padding(horizontal = 16.dp, vertical = 10.dp)) {
            Text("已安装的应用", style = MaterialTheme.typography.titleLarge)
            SurgeSearchField(query, { query = it }, "搜索应用或包名")
            val matches = apps?.filter { it.label.contains(query, true) || it.pkg.contains(query, true) }
            LazyColumn {
                if (matches == null) item { SecondaryText("正在读取应用…") }
                else if (matches.isEmpty()) item { SurgeEmptyState("暂无匹配应用") }
                else items(matches, key = { it.pkg }) { app ->
                    SurgeRow(app.label, app.pkg) { onSelect(app.pkg) }
                }
            }
        }
    }
}

@Suppress("DEPRECATION")
private fun installedApps(context: Context): List<InstalledApp> {
    val manager = context.packageManager
    val apps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        manager.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
    } else manager.getInstalledApplications(0)
    return apps.map { InstalledApp(it.loadLabel(manager).toString(), it.packageName) }.sortedBy { it.label.lowercase() }
}
