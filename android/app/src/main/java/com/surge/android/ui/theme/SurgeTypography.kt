package com.surge.android.ui.theme

import androidx.compose.material3.Typography
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

private fun type(size: Int, line: Int, weight: FontWeight = FontWeight.Normal) = TextStyle(
    fontSize = size.sp, lineHeight = line.sp, fontWeight = weight, fontFeatureSettings = "tnum",
)

val SurgeTypography = Typography(
    headlineSmall = type(26, 34, FontWeight.SemiBold),
    titleLarge = type(20, 27, FontWeight.SemiBold),
    titleMedium = type(16, 23, FontWeight.SemiBold),
    titleSmall = type(14, 20, FontWeight.Medium),
    bodyLarge = type(16, 23),
    bodyMedium = type(14, 20),
    bodySmall = type(12, 17),
    labelLarge = type(14, 20, FontWeight.Medium),
    labelMedium = type(12, 17, FontWeight.Medium),
    labelSmall = type(11, 16, FontWeight.Medium),
)

val SurgeCodeStyle = type(13, 19).copy(fontFamily = FontFamily.Monospace)
