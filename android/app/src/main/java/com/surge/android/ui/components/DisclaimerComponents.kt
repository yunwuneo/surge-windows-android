package com.surge.android.ui.components

import android.content.Context
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Code
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Gavel
import androidx.compose.material.icons.outlined.LinkOff
import androidx.compose.material.icons.outlined.Memory
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import com.surge.android.R
import com.surge.android.ui.theme.LocalSurgeColors
import com.surge.android.ui.theme.SurgeDark

const val DISCLAIMER_VERSION = 1
internal const val ANDROID_APP_TITLE = "Surge for Android"
internal const val ABOUT_DISCLAIMER_TITLE = "关于与免责声明"
internal const val WELCOME_DISCLAIMER_TITLE = "欢迎与免责声明"
internal const val DISCLAIMER_BADGE_SHORT = "非官方"
internal const val DISCLAIMER_BADGE_FULL = "非官方 · 社区开源"
internal const val DISCLAIMER_APP_DESCRIPTION = "独立第三方 Surge 配置语法兼容客户端 · 基于 sing-box (libbox) 开源内核"

private const val UI_PREFERENCES = "surge-ui"
private const val ACCEPTED_VERSION_KEY = "disclaimer-accepted-version"
private const val CALLOUT_TITLE = "重要声明：本软件与正版 Surge 无任何关系"
private const val CALLOUT_SUMMARY = "本软件为独立开发的第三方开源社区项目，与正版 Surge / NSSurge 及其开发者 Yachen Liu 没有任何隶属、授权、赞助或合作关系。"

fun isDisclaimerAccepted(context: Context): Boolean =
    context.getSharedPreferences(UI_PREFERENCES, Context.MODE_PRIVATE)
        .getInt(ACCEPTED_VERSION_KEY, 0) >= DISCLAIMER_VERSION

fun markDisclaimerAccepted(context: Context) {
    context.getSharedPreferences(UI_PREFERENCES, Context.MODE_PRIVATE)
        .edit().putInt(ACCEPTED_VERSION_KEY, DISCLAIMER_VERSION).apply()
}

@Composable
internal fun DisclaimerBrandIcon() {
    val colors = LocalSurgeColors.current
    Box(
        Modifier.size(48.dp).background(colors.accent, MaterialTheme.shapes.medium),
        contentAlignment = Alignment.Center,
    ) {
        Icon(painterResource(R.drawable.ic_qs_surge_off), null, Modifier.size(28.dp), tint = colors.onAccent)
    }
}

@Composable
fun DisclaimerBadge(label: String = DISCLAIMER_BADGE_FULL, modifier: Modifier = Modifier) {
    val colors = LocalSurgeColors.current
    val isDark = colors == SurgeDark
    Surface(
        modifier = modifier,
        shape = MaterialTheme.shapes.extraSmall,
        color = colors.orange.copy(alpha = if (isDark) 0.14f else 0.08f).compositeOver(colors.surface),
        border = BorderStroke(1.dp, colors.orange.copy(alpha = 0.40f)),
        tonalElevation = 0.dp,
    ) {
        Text(
            label, Modifier.padding(horizontal = 7.dp, vertical = 3.dp),
            color = colors.orange, style = MaterialTheme.typography.labelSmall,
            maxLines = 1, overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
fun DisclaimerCalloutCard(modifier: Modifier = Modifier) {
    val colors = LocalSurgeColors.current
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = colors.surface,
        border = BorderStroke(1.2.dp, colors.orange.copy(alpha = 0.55f)),
        tonalElevation = 0.dp,
    ) {
        Column(
            Modifier.fillMaxWidth()
                .background(colors.orange.copy(alpha = if (colors == SurgeDark) 0.12f else 0.08f))
                .drawBehind { drawRect(colors.orange, size = Size(4.dp.toPx(), size.height)) }
                .padding(start = 16.dp, end = 14.dp, top = 14.dp, bottom = 14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(Icons.Outlined.WarningAmber, null, Modifier.size(20.dp), tint = colors.orange)
                Text(
                    CALLOUT_TITLE, Modifier.semantics { heading() },
                    color = colors.orange, style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            Text(CALLOUT_SUMMARY, color = colors.text, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
fun DisclaimerPointsList(modifier: Modifier = Modifier) {
    val colors = LocalSurgeColors.current
    SurgeGroupedList(modifier) {
        DisclaimerPoint(
            Icons.Outlined.LinkOff, colors.orange, "非官方独立项目",
            AnnotatedString("由社区独立发起与维护，非正版 Surge / NSSurge（iOS / macOS / tvOS）官方版本，亦未获得 Yachen Liu 授权或背书。"),
        )
        SurgeDivider()
        DisclaimerPoint(
            Icons.Outlined.Memory, colors.accent, "不含原版代码与协议",
            AnnotatedString("不包含原版 Surge 的任何闭源代码、二进制文件或私有协议，底层代理数据面基于开源 sing-box 内核构建。"),
        )
        SurgeDivider()
        DisclaimerPoint(
            Icons.Outlined.Code, colors.accent, "仅兼容配置语法",
            AnnotatedString("仅提供对 Surge 公开 .conf 与 .sgmodule 配置语法的解析与兼容支持，部分原版专属特性或行为可能存在差异。"),
        )
        SurgeDivider()
        DisclaimerPoint(
            Icons.Outlined.Gavel, colors.orange, "商标归属与技术支持",
            buildAnnotatedString {
                append("Surge、NSSurge 等名称与商标均归各自权利人所有，此处提及仅用于说明语法兼容性。")
                withStyle(SpanStyle(color = colors.text, fontWeight = FontWeight.SemiBold)) { append("请勿") }
                append("就本软件的问题向正版 Surge 官方渠道寻求支持或反馈。")
            },
        )
        SurgeDivider()
        DisclaimerPoint(
            Icons.Outlined.Description, colors.secondary, "开源许可与免责",
            AnnotatedString("本软件以 MIT 许可证按“现状”（AS IS）提供，不作任何明示或暗示的担保。使用前请自行核验配置来源并遵守当地法律法规。"),
        )
    }
}

@Composable
private fun DisclaimerPoint(icon: ImageVector, tint: Color, title: String, body: AnnotatedString) {
    val colors = LocalSurgeColors.current
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 12.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Box(
            Modifier.size(32.dp).background(colors.control, MaterialTheme.shapes.small),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, null, Modifier.size(18.dp), tint = tint)
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, color = colors.text, style = MaterialTheme.typography.titleSmall)
            Text(body, color = colors.secondary, style = MaterialTheme.typography.bodySmall)
        }
    }
}
