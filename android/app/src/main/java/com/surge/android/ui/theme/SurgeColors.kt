package com.surge.android.ui.theme

import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

data class SurgeColors(
    val backdrop: Color, val surface: Color, val text: Color, val secondary: Color,
    val outline: Color, val control: Color, val accent: Color, val onAccent: Color,
    val green: Color, val orange: Color, val red: Color,
    val download: Color = Color(0xFF0CBEFF), val upload: Color = Color(0xFF20CDCD),
    val separator: Color = outline,
)

val SurgeLight = SurgeColors(
    Color(0xFFE9E9EB), Color(0xFFFBFBFB), Color(0xFF131417), Color(0xFF62666F),
    Color(0x1F000000), Color(0x0F000000), Color(0xFF007AFF), Color.White,
    Color(0xFF207B3A), Color(0xFFA55700), Color(0xFFCA2923),
)

val SurgeDark = SurgeColors(
    Color(0xFF2A2A2C), Color(0xFF222224), Color(0xFFEAEAEA), Color(0xFF9A9EA8),
    Color(0xFF59595D), Color(0xFF38383A), Color(0xFF0A84FF), Color.White,
    Color(0xFF30D158), Color(0xFFFF9F0A), Color(0xFFFF6961),
    separator = Color(0xFF414145),
)

val LocalSurgeColors = staticCompositionLocalOf { SurgeLight }
