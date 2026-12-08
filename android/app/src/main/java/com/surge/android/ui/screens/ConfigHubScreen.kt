package com.surge.android.ui.screens

import android.app.Application
import android.content.Context
import android.text.format.Formatter
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.compose.currentStateAsState
import androidx.lifecycle.viewmodel.compose.viewModel
import com.surge.android.BuildConfig
import com.surge.android.core.SurgeRuntimeHolder
import com.surge.android.core.SurgeThemeMode
import com.surge.android.core.SurgeUiState
import com.surge.android.ui.components.*
import com.surge.android.ui.theme.LocalSurgeColors
import com.surge.android.update.DownloadProgress
import com.surge.android.update.InstallResult

@Composable
fun ConfigHubScreen(
    state: SurgeUiState, runtime: SurgeRuntimeHolder,
    profiles: () -> Unit, mitm: () -> Unit, about: () -> Unit,
) {
    val action = rememberSurgeAction(runtime)
    val context = LocalContext.current
    val updater: AppUpdateViewModel = viewModel { AppUpdateViewModel(context.applicationContext as Application) }
    val updateState by updater.state.collectAsStateWithLifecycle()
    val lifecycleState by LocalLifecycleOwner.current.lifecycle.currentStateAsState()
    DisposableEffect(updater) {
        onDispose(updater::cancelDownload)
    }
    LaunchedEffect(lifecycleState, updateState.apk, updateState.installResult) {
        if (lifecycleState == Lifecycle.State.RESUMED && updateState.apk != null) {
            when (updateState.installResult) {
                null -> updater.install(context)
                InstallResult.PermissionRequired -> updater.refreshInstallPermission(context)
                else -> Unit
            }
        }
    }

    LazyColumn(contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        item {
            SurgeGroupedList {
                SurgeRow("配置与模块", "配置文件、模块、外部资源与编译预览", onClick = profiles)
                SurgeDivider()
                SurgeRow("MITM 与脚本", "证书、重写、脚本与日志", onClick = mitm)
            }
        }
        item {
            SurgeSection("外观") {
                SurgeSegmentedControl(SurgeThemeMode.entries, state.themeMode, SurgeThemeMode::label, runtime::setThemeMode)
            }
        }
        item {
            AppUpdateCard(
                state = updateState,
                onCheck = updater::checkForUpdate,
                onDownload = updater::download,
                onCancelDownload = updater::cancelDownload,
                onInstall = { updater.install(context) },
                onInstallSettings = { updater.openInstallSettings(context) },
                onOpenPortal = { updater.openPortal(context) },
            )
        }
        item {
            SurgeSection("关于与声明") {
                SurgeGroupedList {
                    SurgeRow(
                        title = ABOUT_DISCLAIMER_TITLE,
                        subtitle = "独立第三方开源项目 · 与正版 Surge 无任何关系",
                        trailingContent = { DisclaimerBadge(DISCLAIMER_BADGE_SHORT) },
                        onClick = about,
                    )
                }
            }
        }
        item {
            SurgeSection("分应用绕过") {
                SurgeCard {
                    SecondaryText("Surge 自动绕过自身流量。使用 PACKAGE-NAME 规则可按应用包名选择出站策略。")
                    SecondaryText("Android 10 及以上支持连接所属应用查询。")
                }
            }
        }
        item {
            SurgeCard {
                SurgeSection("演示模式", action = {
                    Switch(state.status?.demoMode == true, enabled = !state.loading && !state.vpnRunning && !state.connecting,
                        onCheckedChange = { enabled -> action("切换演示模式失败。") { runtime.setDemoMode(enabled) } })
                }) {
                    SecondaryText("使用模拟流量浏览请求、策略与规则。")
                }
            }
        }
        item {
            Text(
                "$ANDROID_APP_TITLE v${BuildConfig.VERSION_NAME} · 非官方社区开源项目 · MIT",
                Modifier.fillMaxWidth(), color = LocalSurgeColors.current.secondary,
                style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center,
            )
        }
    }
}

@Composable
private fun AppUpdateCard(
    state: AppUpdateUiState,
    onCheck: () -> Unit,
    onDownload: () -> Unit,
    onCancelDownload: () -> Unit,
    onInstall: () -> Unit,
    onInstallSettings: () -> Unit,
    onOpenPortal: () -> Unit,
) {
    SurgeSection("应用更新") {
        SurgeCard {
            SecondaryText("当前版本 ${BuildConfig.VERSION_NAME} · ${BuildConfig.UPDATE_CHANNEL} 渠道")
            if (BuildConfig.TEAM_UPDATE_TOKEN.isBlank()) {
                SecondaryText("此构建未配置更新令牌，可前往下载门户获取更新。")
                SurgeButton("打开下载门户", action = onOpenPortal)
            } else {
                SurgeButton(if (state.checking) "正在检查…" else "检查更新", enabled = !state.busy, action = onCheck)
            }

            state.update?.let { update ->
                if (update.updateAvailable) {
                    val importance = if (update.critical) " · 重要更新" else ""
                    val versionLabel = update.latestVersion?.let { "新版本 $it" } ?: "发现新版本"
                    Text("$versionLabel$importance", style = MaterialTheme.typography.titleSmall)
                    update.changelog?.let { SecondaryText(it) }
                    if (state.progress == null && state.apk == null) {
                        SurgeButton("下载并安装", primary = true, action = onDownload)
                    }
                } else {
                    SecondaryText("当前已是最新版本。")
                }
            }

            state.progress?.let {
                ApkDownloadProgress(it, LocalContext.current)
                SurgeButton("取消下载", action = onCancelDownload)
            }
            state.apk?.let { apk ->
                val fingerprint = "${apk.sha256.take(16)}…${apk.sha256.takeLast(8)}"
                SecondaryText("APK 已校验 · SHA-256 $fingerprint")
                when (val result = state.installResult) {
                    null -> SecondaryText("正在准备安装…")
                    InstallResult.PermissionRequired -> {
                        if (state.canInstall) {
                            SurgeButton("继续安装", primary = true, action = onInstall)
                        } else {
                            SecondaryText("请在系统设置中允许 Surge 安装未知来源的应用。")
                            SurgeButton("前往授权", primary = true, action = onInstallSettings)
                        }
                    }
                    InstallResult.InstallerOpened -> {
                        SecondaryText("已打开系统安装器，请在安装器中确认。")
                        SurgeButton("再次打开安装器", action = onInstall)
                    }
                    is InstallResult.Failed -> {
                        Text(result.message, color = MaterialTheme.colorScheme.error)
                        SurgeButton("重试安装", action = onInstall)
                    }
                }
            }
            state.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        }
    }
}

@Composable
private fun ApkDownloadProgress(progress: DownloadProgress, context: Context) {
    val downloaded = Formatter.formatShortFileSize(context, progress.downloaded)
    val total = progress.total
    if (total != null && total > 0L) {
        val fraction = (progress.downloaded.toDouble() / total).toFloat().coerceIn(0f, 1f)
        LinearProgressIndicator(progress = { fraction }, modifier = Modifier.fillMaxWidth())
        val totalSize = Formatter.formatShortFileSize(context, total)
        val status = if (progress.downloaded == total) "正在校验" else "已下载"
        SecondaryText("$status · $downloaded / $totalSize")
    } else {
        LinearProgressIndicator(Modifier.fillMaxWidth())
        SecondaryText("已下载 $downloaded")
    }
}
