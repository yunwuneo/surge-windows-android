package com.surge.android.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.surge.android.ui.components.*
import com.surge.android.ui.theme.LocalSurgeColors
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
fun WelcomeScreen(isReview: Boolean, versionName: String, onAccept: () -> Unit, onClose: () -> Unit) {
    val colors = LocalSurgeColors.current
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    var acknowledged by rememberSaveable { mutableStateOf(false) }

    BackHandler {
        if (isReview) onClose()
        else if (snackbar.currentSnackbarData == null) {
            val message = if (acknowledged) "请点击底部「我已知晓，开始使用」完成确认" else "请先阅读并勾选底部确认框后继续使用"
            scope.launch { snackbar.showSnackbar(message) }
        }
    }

    Scaffold(
        modifier = Modifier.fillMaxSize().background(colors.backdrop),
        containerColor = colors.backdrop,
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
        snackbarHost = {
            Box(Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal))) {
                SurgeSnackbarHost(snackbar)
            }
        },
        topBar = {
            if (isReview) {
                TopAppBar(
                    title = {
                        Text(
                            WELCOME_DISCLAIMER_TITLE, style = MaterialTheme.typography.headlineSmall,
                            maxLines = 1, overflow = TextOverflow.Ellipsis,
                        )
                    },
                    navigationIcon = {
                        IconButton(onClick = onClose) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "返回") }
                    },
                    windowInsets = WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal + WindowInsetsSides.Top),
                    colors = TopAppBarDefaults.topAppBarColors(containerColor = colors.backdrop),
                )
            }
        },
        bottomBar = {
            Surface(Modifier.fillMaxWidth(), color = colors.surface, tonalElevation = 0.dp) {
                Column {
                    SurgeDivider()
                    Box(
                        Modifier.fillMaxWidth()
                            .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal))
                            .navigationBarsPadding(),
                        contentAlignment = Alignment.TopCenter,
                    ) {
                        Column(
                            Modifier.widthIn(max = 600.dp).fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            if (!isReview) {
                                WelcomeAcknowledgement(acknowledged) { acknowledged = it }
                            }
                            Button(
                                onClick = if (isReview) onClose else onAccept,
                                enabled = isReview || acknowledged,
                                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                                shape = MaterialTheme.shapes.medium,
                            ) {
                                Text(if (isReview) "关闭" else "我已知晓，开始使用")
                            }
                        }
                    }
                }
            }
        },
    ) { padding ->
        Box(
            Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding)
                .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal))
                .then(
                    if (isReview) Modifier
                    else Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top)),
                ),
            contentAlignment = Alignment.TopCenter,
        ) {
            Column(
                Modifier.widthIn(max = 600.dp).fillMaxWidth().verticalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 20.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    DisclaimerBrandIcon()
                    Text(
                        "欢迎使用 $ANDROID_APP_TITLE", Modifier.semantics { heading() },
                        color = colors.text, style = MaterialTheme.typography.headlineSmall,
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        DisclaimerBadge()
                        SurgeTag("v$versionName")
                    }
                    Text(DISCLAIMER_APP_DESCRIPTION, color = colors.secondary, style = MaterialTheme.typography.bodyMedium)
                }
                DisclaimerCalloutCard()
                DisclaimerPointsList()
                if (!isReview) {
                    SecondaryText("后续可随时在「配置 → $ABOUT_DISCLAIMER_TITLE」中重新查看本声明。")
                }
            }
        }
    }
}

@Composable
private fun WelcomeAcknowledgement(acknowledged: Boolean, onChange: (Boolean) -> Unit) {
    val colors = LocalSurgeColors.current
    Surface(
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        shape = MaterialTheme.shapes.medium,
        color = if (acknowledged) colors.accent.copy(alpha = 0.12f) else colors.backdrop.copy(alpha = 0.6f),
        border = BorderStroke(1.dp, if (acknowledged) colors.accent.copy(alpha = 0.45f) else colors.outline),
        tonalElevation = 0.dp,
    ) {
        Row(
            Modifier.fillMaxWidth().toggleable(acknowledged, role = Role.Checkbox, onValueChange = onChange)
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Checkbox(checked = acknowledged, onCheckedChange = null)
            Text(
                "我已阅读并知晓：本软件为非官方开源项目，与正版 Surge 无任何关系",
                color = colors.text, style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}
