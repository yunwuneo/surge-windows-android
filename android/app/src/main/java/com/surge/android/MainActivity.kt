package com.surge.android

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.*
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.layout
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.surge.android.core.SurgeRuntimeHolder
import com.surge.android.tile.EXTRA_VPN_TILE_TOKEN
import com.surge.android.tile.PendingVpnIntro
import com.surge.android.tile.vpnTileLaunch
import com.surge.android.ui.SurgeApp
import com.surge.android.ui.components.SecondaryText
import com.surge.android.ui.components.SurgeButton
import com.surge.android.ui.components.SurgeCard
import com.surge.android.ui.components.isDisclaimerAccepted
import com.surge.android.ui.components.markDisclaimerAccepted
import com.surge.android.ui.screens.WelcomeScreen
import com.surge.android.ui.theme.LocalSurgeColors
import com.surge.android.ui.theme.SurgeTheme
import com.surge.android.ui.theme.surgeDarkTheme
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map

class MainActivity : ComponentActivity() {
    private val runtime by lazy { SurgeRuntimeHolder.get(applicationContext) }
    private val pendingVpnIntro by viewModels<PendingVpnIntro>()
    private var disclaimerAccepted by mutableStateOf(false)
    private var notificationMissing by mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        disclaimerAccepted = isDisclaimerAccepted(this)
        acceptTileRequest(intent)
        val initialThemeMode = runtime.state.value.themeMode
        setContent {
            val themeModes = remember { runtime.state.map { it.themeMode }.distinctUntilChanged() }
            val themeMode by themeModes.collectAsStateWithLifecycle(initialThemeMode)
            val dark = surgeDarkTheme(themeMode)
            DisposableEffect(dark) {
                val statusBar = if (dark) SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                    else SystemBarStyle.light(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT)
                val navigationBar = if (dark) SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                    else SystemBarStyle.light(android.graphics.Color.TRANSPARENT, android.graphics.Color.argb(0x80, 0x1B, 0x1B, 0x1B))
                enableEdgeToEdge(statusBarStyle = statusBar, navigationBarStyle = navigationBar)
                onDispose { }
            }
            SurgeTheme(dark) { Content() }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        acceptTileRequest(intent)
    }

    override fun onResume() {
        super.onResume()
        disclaimerAccepted = isDisclaimerAccepted(this)
        runtime.refreshVpnPermission()
        notificationMissing = missingNotificationPermission()
    }

    private fun acceptTileRequest(intent: Intent?) {
        val token = runCatching { intent?.getStringExtra(EXTRA_VPN_TILE_TOKEN) }.getOrNull()
        if (intent != null && vpnTileLaunch.consumeToken(token, intent.flags)) {
            pendingVpnIntro.request()
        }
    }

    private fun missingNotificationPermission() =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun Content() {
        val state by runtime.state.collectAsStateWithLifecycle()
        val context = LocalContext.current
        val preferences = remember { getPreferences(MODE_PRIVATE) }
        var reviewWelcome by rememberSaveable { mutableStateOf(false) }
        var intro by rememberSaveable { mutableStateOf(false) }
        var promptedNotifications by rememberSaveable {
            mutableStateOf(preferences.getBoolean("notifications-prompted", false))
        }

        val vpnPermission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            runtime.refreshVpnPermission()
            if (result.resultCode == RESULT_OK && VpnService.prepare(context) == null) runtime.startVpn()
            else runtime.reportVpnPermissionDenied()
        }
        val notifications = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
            promptedNotifications = true
            preferences.edit().putBoolean("notifications-prompted", true).apply()
            notificationMissing = missingNotificationPermission()
        }

        fun prepareVpn() {
            runCatching {
                val prompt = VpnService.prepare(context)
                if (prompt == null) runtime.startVpn() else vpnPermission.launch(prompt)
            }.onFailure { runtime.reportVpnPermissionDenied() }
        }

        LaunchedEffect(disclaimerAccepted, reviewWelcome, pendingVpnIntro.pending) {
            if (pendingVpnIntro.consumeIfReady(disclaimerAccepted, reviewWelcome) && !runtime.state.value.vpnRunning) {
                if (VpnService.prepare(context) == null) runtime.startVpn()
                else intro = true
            }
        }

        if (!disclaimerAccepted) {
            WelcomeScreen(
                isReview = false,
                versionName = BuildConfig.VERSION_NAME,
                onAccept = {
                    markDisclaimerAccepted(context)
                    disclaimerAccepted = true
                },
                onClose = {},
            )
            return
        }

        Box(Modifier.fillMaxSize()) {
            // Keep the navigation state, including the About list, while the review page covers it.
            Box(Modifier.fillMaxSize().layout { measurable, constraints ->
                val placeable = measurable.measure(constraints)
                layout(placeable.width, placeable.height) {
                    if (!reviewWelcome) placeable.placeRelative(0, 0)
                }
            }) {
                SurgeApp(
                    state, runtime, toggleVpn = {
                        if (state.vpnRunning) runtime.stopVpn()
                        else if (VpnService.prepare(context) != null && !preferences.getBoolean("vpn-intro", false)) intro = true
                        else prepareVpn()
                    },
                    openVpnSettings = {
                        runCatching { context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }
                            .onFailure { runtime.reportError("无法打开系统 VPN 设置。") }
                    },
                    notificationPermissionMissing = notificationMissing,
                    requestNotifications = {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            val permission = Manifest.permission.POST_NOTIFICATIONS
                            if (promptedNotifications && !ActivityCompat.shouldShowRequestPermissionRationale(this@MainActivity, permission)) {
                                runCatching {
                                    startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                                        .putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
                                }.onFailure { runtime.reportError("无法打开系统通知设置。") }
                            } else {
                                notifications.launch(permission)
                            }
                        }
                    },
                    onReviewWelcome = { reviewWelcome = true },
                )
            }
            if (reviewWelcome) {
                WelcomeScreen(
                    isReview = true,
                    versionName = BuildConfig.VERSION_NAME,
                    onAccept = {},
                    onClose = { reviewWelcome = false },
                )
            }
        }
        if (intro && !reviewWelcome) {
            ModalBottomSheet({ intro = false }, containerColor = LocalSurgeColors.current.backdrop, tonalElevation = 0.dp) {
                SurgeCard(Modifier.padding(horizontal = 16.dp, vertical = 10.dp)) {
                    Text("允许 Surge 建立 VPN", style = MaterialTheme.typography.titleLarge)
                    SecondaryText("Android VPN 授权让 Surge 在本机按配置处理流量，并在通知栏显示连接状态。")
                    SecondaryText("Android 同时只允许一个 VPN 连接。始终开启的其他 VPN 可能需要先在系统设置中停用。")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        SurgeButton("继续", enabled = !state.loading, primary = true) {
                            intro = false
                            preferences.edit().putBoolean("vpn-intro", true).apply()
                            if (!state.vpnRunning) prepareVpn()
                        }
                        TextButton({ intro = false }) { Text("稍后") }
                    }
                }
            }
        }
    }
}
