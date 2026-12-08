package com.surge.android.ui.theme

import android.database.ContentObserver
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.platform.LocalContext
import com.surge.android.core.SurgeThemeMode

val LocalReducedMotion = staticCompositionLocalOf { false }

@Composable
fun surgeDarkTheme(mode: SurgeThemeMode): Boolean = when (mode) {
    SurgeThemeMode.SYSTEM -> isSystemInDarkTheme()
    SurgeThemeMode.LIGHT -> false
    SurgeThemeMode.DARK -> true
}

@Composable
fun SurgeTheme(dark: Boolean, content: @Composable () -> Unit) {
    val colors = if (dark) SurgeDark else SurgeLight
    val resolver = LocalContext.current.contentResolver
    val setting = Settings.Global.ANIMATOR_DURATION_SCALE
    var reducedMotion by remember(resolver) {
        mutableStateOf(Settings.Global.getFloat(resolver, setting, 1f) == 0f)
    }
    DisposableEffect(resolver) {
        val observer = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) {
                reducedMotion = Settings.Global.getFloat(resolver, setting, 1f) == 0f
            }
        }
        resolver.registerContentObserver(Settings.Global.getUriFor(setting), false, observer)
        onDispose { resolver.unregisterContentObserver(observer) }
    }
    val base = if (dark) darkColorScheme() else lightColorScheme()
    val scheme = base.copy(
        primary = colors.accent, onPrimary = colors.onAccent,
        primaryContainer = colors.accent.copy(alpha = .16f), onPrimaryContainer = colors.text,
        secondary = colors.accent, onSecondary = colors.onAccent,
        secondaryContainer = colors.accent.copy(alpha = .16f), onSecondaryContainer = colors.text,
        background = colors.backdrop, onBackground = colors.text,
        surface = colors.surface, onSurface = colors.text,
        surfaceVariant = colors.surface, onSurfaceVariant = colors.secondary,
        surfaceContainerLowest = colors.surface, surfaceContainerLow = colors.surface,
        surfaceContainer = colors.surface, surfaceContainerHigh = colors.surface, surfaceContainerHighest = colors.surface,
        surfaceDim = colors.backdrop, surfaceBright = colors.surface, surfaceTint = colors.surface,
        outline = colors.outline, outlineVariant = colors.outline, error = colors.red,
    )
    CompositionLocalProvider(LocalSurgeColors provides colors, LocalReducedMotion provides reducedMotion) {
        MaterialTheme(colorScheme = scheme, shapes = SurgeShapes, typography = SurgeTypography, content = content)
    }
}
