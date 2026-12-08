package com.surge.android.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.surge.android.core.SurgeRuntimeHolder
import com.surge.android.core.SurgeUiState
import com.surge.android.core.formatDelay
import com.surge.android.core.isRejectPolicy
import com.surge.android.core.label
import com.surge.android.ui.theme.LocalReducedMotion
import com.surge.android.ui.theme.LocalSurgeColors
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import uniffi.surge_uniffi.FfiExternalResourceItem
import uniffi.surge_uniffi.FfiOutboundMode

@Composable
fun SurgeCard(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Surface(modifier.fillMaxWidth(), MaterialTheme.shapes.large, LocalSurgeColors.current.surface,
        tonalElevation = 0.dp) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp), content = content)
    }
}

@Composable
fun SurgeGroupedList(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Surface(modifier.fillMaxWidth(), MaterialTheme.shapes.large, LocalSurgeColors.current.surface,
        tonalElevation = 0.dp) {
        Column(content = content)
    }
}

@Composable
fun SurgeRow(
    title: String, subtitle: String? = null, trailing: String? = null,
    startIndent: Dp = 0.dp,
    trailingIcon: ImageVector = Icons.Filled.ChevronRight, trailingIconLabel: String? = null,
    trailingContent: (@Composable () -> Unit)? = null,
    onClick: (() -> Unit)? = null,
) {
    val click = if (onClick == null) Modifier else Modifier.clickable(onClick = onClick)
    Row(
        Modifier.fillMaxWidth().then(click).heightIn(min = 48.dp)
            .padding(start = 14.dp + startIndent, end = 14.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            if (!subtitle.isNullOrBlank()) SecondaryText(subtitle)
        }
        if (trailing != null) SecondaryText(trailing, Modifier.widthIn(max = 140.dp))
        trailingContent?.invoke()
        if (onClick != null) Icon(trailingIcon, trailingIconLabel, Modifier.size(18.dp), tint = LocalSurgeColors.current.secondary)
    }
}

@Composable
fun SurgeSection(title: String, action: (@Composable () -> Unit)? = null, content: @Composable () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(title, Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
            action?.invoke()
        }
        content()
    }
}

@Composable
fun SurgeStatusDot(active: Boolean, color: Color = if (active) LocalSurgeColors.current.green else LocalSurgeColors.current.secondary) {
    Box(Modifier.size(6.dp).background(color, CircleShape))
}

@Composable
fun SurgeTag(label: String) {
    val colors = LocalSurgeColors.current
    val color = if (isRejectPolicy(label)) colors.red else colors.secondary
    Text(label, Modifier.background(color.copy(alpha = .12f), MaterialTheme.shapes.extraSmall)
        .padding(horizontal = 7.dp, vertical = 3.dp), color, maxLines = 1, overflow = TextOverflow.Ellipsis,
        style = MaterialTheme.typography.labelSmall)
}

@Composable
fun SurgeDivider() = HorizontalDivider(thickness = 0.5.dp, color = LocalSurgeColors.current.separator)

@Composable
fun SurgeMetric(title: String, value: String, indicatorColor: Color, modifier: Modifier = Modifier) {
    Column(modifier) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            SurgeStatusDot(active = true, color = indicatorColor)
            SecondaryText(title)
        }
        Text(value, color = LocalSurgeColors.current.text, style = MaterialTheme.typography.titleLarge)
    }
}

@Composable
fun <T> SurgeSegmentedControl(options: List<T>, selected: T, label: (T) -> String, onSelect: (T) -> Unit) {
    val colors = LocalSurgeColors.current
    val shape = MaterialTheme.shapes.medium
    val reduced = LocalReducedMotion.current
    Row(Modifier.fillMaxWidth().background(colors.control, shape).padding(2.dp).selectableGroup()) {
        options.forEach { option ->
            val active = option == selected
            val fill = animateColorAsState(
                if (active) colors.accent.copy(alpha = .17f) else Color.Transparent,
                if (reduced) snap() else tween(120), label = "segment",
            )
            Box(Modifier.weight(1f).heightIn(min = 48.dp).clip(shape).background(fill.value, shape)
                .selectable(active, role = Role.Tab, onClick = { onSelect(option) }).padding(horizontal = 4.dp),
                contentAlignment = Alignment.Center) {
                Text(label(option), color = if (active) colors.text else colors.secondary,
                    style = MaterialTheme.typography.labelMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}

@Composable
fun SurgeButton(label: String, enabled: Boolean = true, primary: Boolean = false, action: () -> Unit) {
    if (primary) Button(action, Modifier.heightIn(min = 48.dp), enabled = enabled, shape = MaterialTheme.shapes.medium) {
        Text(label)
    } else OutlinedButton(action, Modifier.heightIn(min = 48.dp), enabled = enabled,
        shape = MaterialTheme.shapes.medium, border = BorderStroke(1.dp, LocalSurgeColors.current.outline)) {
        Text(label, color = if (enabled) LocalSurgeColors.current.text else LocalSurgeColors.current.secondary)
    }
}

@Composable
fun SurgeSearchField(value: String, onChange: (String) -> Unit, hint: String) {
    OutlinedTextField(value, onChange, Modifier.fillMaxWidth(), singleLine = true,
        placeholder = { Text(hint, style = MaterialTheme.typography.bodyMedium) },
        leadingIcon = { Icon(Icons.Filled.Search, null) }, shape = MaterialTheme.shapes.medium,
        trailingIcon = if (value.isNotEmpty()) {
            { IconButton({ onChange("") }) { Icon(Icons.Filled.Close, "清除搜索") } }
        } else null,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri))
}

@Composable
fun SurgeBanner(message: String, warning: Boolean = false, action: (@Composable () -> Unit)? = null) {
    val colors = LocalSurgeColors.current
    Surface(color = colors.surface, shape = MaterialTheme.shapes.medium,
        border = BorderStroke(1.dp, if (warning) colors.orange.copy(alpha = .55f) else colors.outline),
        tonalElevation = 0.dp) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(message, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
            action?.invoke()
        }
    }
}

@Composable
fun SurgeEmptyState(title: String, hint: String? = null) {
    SurgeCard {
        Text(title, style = MaterialTheme.typography.titleSmall)
        if (hint != null) SecondaryText(hint)
    }
}

@Composable
fun PolicyTile(name: String, selected: Boolean, delayMs: ULong?, tested: Boolean, modifier: Modifier = Modifier, action: () -> Unit) {
    val colors = LocalSurgeColors.current
    val delayColor = when {
        delayMs == null || delayMs >= 260UL -> colors.red
        delayMs >= 120UL -> colors.orange
        else -> colors.green
    }
    Surface(selected = selected, onClick = action, modifier = modifier.heightIn(min = 60.dp),
        shape = MaterialTheme.shapes.medium, color = colors.surface, tonalElevation = 0.dp,
        border = BorderStroke(if (selected) 1.5.dp else 1.dp, if (selected) colors.accent else colors.outline)) {
        Row(Modifier.padding(10.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(name, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis,
                    color = if (isRejectPolicy(name)) colors.red else colors.text)
                if (tested) Text(formatDelay(delayMs), color = delayColor, style = MaterialTheme.typography.labelSmall)
            }
            if (selected) Icon(Icons.Filled.Check, "已选择", Modifier.size(17.dp), tint = colors.accent)
        }
    }
}

@Composable
fun ExternalResourceCard(item: FfiExternalResourceItem, refresh: () -> Unit) {
    SurgeCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(item.displayLabel, Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
            SurgeTag(item.status)
        }
        SecondaryText(listOfNotNull(item.host, item.entryCount?.let { "$it 项" }).joinToString(" · "))
        item.lastError?.let { Text(it, color = LocalSurgeColors.current.red, style = MaterialTheme.typography.bodySmall) }
        SurgeButton("刷新", action = refresh)
    }
}

@Composable
fun SurgeSnackbarHost(state: SnackbarHostState) = SnackbarHost(state) { data ->
    Snackbar(snackbarData = data, containerColor = LocalSurgeColors.current.surface,
        contentColor = LocalSurgeColors.current.text, actionColor = LocalSurgeColors.current.accent)
}

val LocalSurgeFeedback = staticCompositionLocalOf<(String) -> Unit> { {} }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun QuickControlBottomSheet(
    state: SurgeUiState, toggle: () -> Unit, setMode: (FfiOutboundMode) -> Unit, dismiss: () -> Unit,
) {
    ModalBottomSheet(dismiss, containerColor = LocalSurgeColors.current.backdrop, tonalElevation = 0.dp) {
        SurgeCard(Modifier.padding(horizontal = 16.dp, vertical = 10.dp)) {
            Text("快捷控制", style = MaterialTheme.typography.titleLarge)
            SurgeRow(state.status?.activeProfileName ?: "Surge", trailing = if (state.vpnRunning) "VPN 已连接" else "VPN 已停止")
            OutboundModeControl(state.status?.outboundMode ?: FfiOutboundMode.RULE, setMode)
            SurgeButton(if (state.vpnRunning) "停止 VPN" else "启动 VPN", !state.connecting, primary = true) {
                dismiss()
                toggle()
            }
        }
    }
}

@Composable
fun OutboundModeControl(mode: FfiOutboundMode, onSelect: (FfiOutboundMode) -> Unit) = SurgeSegmentedControl(
    listOf(FfiOutboundMode.RULE, FfiOutboundMode.GLOBAL, FfiOutboundMode.DIRECT), mode, FfiOutboundMode::label, onSelect,
)

@Composable
fun SecondaryText(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier, color = LocalSurgeColors.current.secondary, style = MaterialTheme.typography.bodySmall)
}

@Composable
fun rememberSurgeAction(runtime: SurgeRuntimeHolder): (String, suspend () -> Unit) -> Unit {
    val scope = rememberCoroutineScope()
    return { errorMessage, block ->
        scope.launch {
            try {
                block()
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                runtime.reportError(errorMessage)
            }
        }
    }
}
