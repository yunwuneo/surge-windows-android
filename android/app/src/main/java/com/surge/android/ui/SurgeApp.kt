package com.surge.android.ui

import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.ListAlt
import androidx.compose.material.icons.filled.BarChart
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.surge.android.core.SurgeRuntimeHolder
import com.surge.android.core.SurgeUiState
import com.surge.android.core.label
import com.surge.android.ui.components.*
import com.surge.android.ui.screens.*
import com.surge.android.ui.theme.LocalSurgeColors
import com.surge.android.ui.theme.LocalReducedMotion
import kotlinx.coroutines.launch

private enum class Tab(val route: String, val label: String, val icon: ImageVector) {
    OVERVIEW("overview", "概览", Icons.Filled.Dashboard),
    REQUESTS("requests", "请求", Icons.Filled.BarChart),
    POLICIES("policies", "策略", Icons.Filled.Tune),
    RULES("rules", "规则", Icons.AutoMirrored.Filled.ListAlt),
    CONFIG("config", "配置", Icons.Filled.Settings),
}

private const val PROFILES = "profiles"
private const val MITM = "mitm"
private const val ABOUT = "about"

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SurgeApp(
    state: SurgeUiState, runtime: SurgeRuntimeHolder, toggleVpn: () -> Unit,
    openVpnSettings: () -> Unit, notificationPermissionMissing: Boolean, requestNotifications: () -> Unit,
    onReviewWelcome: () -> Unit,
) {
    val colors = LocalSurgeColors.current
    val reducedMotion = LocalReducedMotion.current
    val navigation = rememberNavController()
    val active by navigation.currentBackStackEntryAsState()
    val route = active?.destination?.route
    val title = when (route) {
        PROFILES -> "配置与模块"
        MITM -> "MITM 与脚本"
        ABOUT -> ABOUT_DISCLAIMER_TITLE
        else -> Tab.entries.firstOrNull { it.route == route }?.label ?: Tab.OVERVIEW.label
    }
    val subPage = route == PROFILES || route == MITM || route == ABOUT
    val snackbar = remember { SnackbarHostState() }
    val snackbarScope = rememberCoroutineScope()
    val feedback: (String) -> Unit = remember(snackbar, snackbarScope) {
        { message -> snackbarScope.launch { snackbar.showSnackbar(message) } }
    }
    val action = rememberSurgeAction(runtime)
    var profileBack by remember { mutableStateOf<(() -> Unit)?>(null) }
    var quickControl by rememberSaveable { mutableStateOf(false) }
    var requestQuery by rememberSaveable { mutableStateOf("") }
    var requestId by rememberSaveable { mutableStateOf<String?>(null) }
    var ruleSeed by rememberSaveable(stateSaver = RuleSeed.Saver) { mutableStateOf(RuleSeed()) }
    var requestEntry by rememberSaveable { mutableIntStateOf(0) }
    var ruleEntry by rememberSaveable { mutableIntStateOf(0) }

    fun go(tab: Tab) {
        navigation.navigate(tab.route) {
            popUpTo(navigation.graph.findStartDestination().id) { saveState = true }
            launchSingleTop = true
            restoreState = true
        }
    }
    fun requests(query: String, id: String? = null) {
        requestQuery = query
        requestId = id
        requestEntry++
        go(Tab.REQUESTS)
    }

    LaunchedEffect(state.notification) {
        val notification = state.notification ?: return@LaunchedEffect
        snackbar.showSnackbar(listOfNotNull(notification.title, notification.subtitle).joinToString(" · "))
        runtime.clearNotification()
    }

    Scaffold(
        containerColor = colors.backdrop,
        snackbarHost = { SurgeSnackbarHost(snackbar) },
        topBar = {
            TopAppBar(
                title = {
                    Text(title, style = MaterialTheme.typography.headlineSmall,
                        maxLines = 1, overflow = TextOverflow.Ellipsis)
                },
                navigationIcon = {
                    if (subPage) IconButton({
                        val back = profileBack.takeIf { route == PROFILES }
                        if (back != null) back() else navigation.popBackStack()
                    }) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, "返回")
                    }
                },
                actions = {
                    if (route != null && route != Tab.OVERVIEW.route && route != ABOUT) {
                        Surface(onClick = { quickControl = true },
                            modifier = Modifier.padding(end = 12.dp).sizeIn(minWidth = 48.dp, minHeight = 48.dp),
                            shape = CircleShape, color = colors.surface,
                            border = BorderStroke(1.dp, colors.outline), tonalElevation = 0.dp) {
                            Row(Modifier.padding(horizontal = 12.dp), verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                val dot = when {
                                    state.connecting -> colors.orange
                                    state.vpnRunning -> colors.green
                                    else -> colors.secondary
                                }
                                SurgeStatusDot(state.vpnRunning, dot)
                                Text(when {
                                    state.connecting -> "连接中"
                                    state.vpnRunning -> listOfNotNull("已连接", state.status?.outboundMode?.label()).joinToString(" · ")
                                    else -> "VPN"
                                }, style = MaterialTheme.typography.labelLarge, maxLines = 1)
                            }
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = colors.backdrop),
            )
        },
        bottomBar = {
            if (!subPage) NavigationBar(containerColor = colors.surface, tonalElevation = 0.dp) {
                Tab.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = route == tab.route, onClick = { go(tab) },
                        icon = { Icon(tab.icon, null) }, label = { Text(tab.label) },
                        colors = NavigationBarItemDefaults.colors(indicatorColor = colors.accent.copy(alpha = .16f),
                            selectedIconColor = colors.accent, selectedTextColor = colors.text,
                            unselectedIconColor = colors.secondary, unselectedTextColor = colors.secondary),
                    )
                }
            }
        },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding)) {
            if (state.loading) LinearProgressIndicator(Modifier.fillMaxWidth())
            if (state.vpnConflict) {
                Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                    SurgeBanner("VPN 授权未完成、已撤销或被其他 VPN 占用。", warning = true) {
                        TextButton(openVpnSettings) { Text("打开系统设置") }
                    }
                }
            }
            state.error?.let { message ->
                Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                    SurgeBanner(message, warning = true) {
                        TextButton(runtime::clearError) { Text("关闭") }
                    }
                }
            }
            CompositionLocalProvider(LocalSurgeFeedback provides feedback) {
                NavHost(navigation, Tab.OVERVIEW.route, Modifier.weight(1f),
                    enterTransition = { if (reducedMotion) EnterTransition.None else fadeIn(tween(140)) },
                    exitTransition = { if (reducedMotion) ExitTransition.None else fadeOut(tween(140)) },
                ) {
                    composable(Tab.OVERVIEW.route) {
                        OverviewScreen(state, runtime, toggleVpn, { requests(it) }, { navigation.navigate(MITM) },
                            notificationPermissionMissing, requestNotifications)
                    }
                    composable(Tab.REQUESTS.route) {
                        key(requestEntry) {
                            RequestsScreen(state, runtime, requestQuery, requestId) { request ->
                                ruleSeed = RuleSeed(request.host, request.packageName.orEmpty(), request.port, request.protocol)
                                ruleEntry++
                                go(Tab.RULES)
                            }
                        }
                    }
                    composable(Tab.POLICIES.route) { PoliciesScreen(state, runtime) }
                    composable(Tab.RULES.route) {
                        RulesScreen(state, runtime, ruleSeed, ruleEntry) { requests(it) }
                    }
                    composable(Tab.CONFIG.route) {
                        ConfigHubScreen(
                            state, runtime,
                            profiles = { navigation.navigate(PROFILES) },
                            mitm = { navigation.navigate(MITM) },
                            about = { navigation.navigate(ABOUT) },
                        )
                    }
                    composable(PROFILES) {
                        ProfilesModulesScreen(state, runtime, { navigation.popBackStack() }) { profileBack = it }
                    }
                    composable(MITM) { MitmScriptsScreen(state, runtime) { requests("", it) } }
                    composable(ABOUT) { AboutScreen(onReviewWelcome = onReviewWelcome) }
                }
            }
        }
    }
    if (quickControl) QuickControlBottomSheet(state, toggleVpn, { mode ->
        action("切换出站模式失败。") { runtime.setOutboundMode(mode) }
    }, { quickControl = false })
}
