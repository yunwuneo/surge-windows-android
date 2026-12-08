package com.surge.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.surge.android.BuildConfig
import com.surge.android.ui.components.*
import com.surge.android.ui.theme.LocalSurgeColors

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AboutScreen(onReviewWelcome: () -> Unit) {
    val colors = LocalSurgeColors.current
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        LazyColumn(
            Modifier.widthIn(max = 600.dp).fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            item {
                SurgeCard {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        DisclaimerBrandIcon()
                        Text(
                            ANDROID_APP_TITLE, Modifier.semantics { heading() },
                            color = colors.text, style = MaterialTheme.typography.titleLarge,
                        )
                    }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        DisclaimerBadge()
                        SurgeTag("v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})")
                        SurgeTag(BuildConfig.UPDATE_CHANNEL)
                    }
                    Text(DISCLAIMER_APP_DESCRIPTION, color = colors.secondary, style = MaterialTheme.typography.bodyMedium)
                    SurgeDivider()
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        AboutDetail("项目性质", "社区开源 · 非官方")
                        AboutDetail("开源协议", "MIT License")
                        AboutDetail("数据面内核", "sing-box (libbox)")
                        AboutDetail("支持系统", "Android 8.0–15")
                    }
                }
            }
            item {
                SurgeSection("重要声明与免责") {
                    SelectionContainer {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            DisclaimerCalloutCard()
                            DisclaimerPointsList()
                        }
                    }
                    OutlinedButton(
                        onClick = onReviewWelcome,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        shape = MaterialTheme.shapes.medium,
                        border = BorderStroke(1.dp, colors.outline),
                    ) {
                        Icon(Icons.Outlined.Visibility, null, Modifier.size(18.dp), tint = colors.text)
                        Spacer(Modifier.width(8.dp))
                        Text("重看$WELCOME_DISCLAIMER_TITLE", color = colors.text)
                    }
                }
            }
            item {
                SurgeSection("开源许可与致谢") {
                    SurgeGroupedList {
                        SurgeRow("sing-box / libbox", "开源通用代理内核（进程内数据面）", "GPL-3.0-or-later")
                        SurgeDivider()
                        SurgeRow("UniFFI", "Rust / Kotlin 跨语言绑定", "MPL-2.0")
                        SurgeDivider()
                        SurgeRow("JNA", "JVM 原生库访问", "Apache-2.0 / LGPL-2.1+")
                        SurgeDivider()
                        SurgeRow("QuickJS (rquickjs)", "本地 JavaScript 脚本引擎", "MIT")
                        SurgeDivider()
                        SurgeRow("Jetpack Compose & Material 3", "Android 声明式 UI 框架", "Apache-2.0")
                    }
                    SecondaryText("本项目遵循 MIT 许可证开源发布。上述第三方组件及商标均归各自权利人所有。")
                }
            }
            item {
                SecondaryText("遇到问题请通过本项目开源仓库或发行渠道反馈，请勿联系正版 Surge / NSSurge 官方支持。")
            }
        }
    }
}

@Composable
private fun AboutDetail(label: String, value: String) {
    val colors = LocalSurgeColors.current
    Row(
        Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        SecondaryText(label, Modifier.weight(1f))
        Text(value, color = colors.text, style = MaterialTheme.typography.bodySmall)
    }
}
