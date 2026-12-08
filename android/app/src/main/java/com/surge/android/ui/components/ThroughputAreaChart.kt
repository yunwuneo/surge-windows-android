package com.surge.android.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.surge.android.core.formatRate
import com.surge.android.ui.theme.LocalSurgeColors
import uniffi.surge_uniffi.FfiTrafficPoint
import kotlin.math.ceil
import kotlin.math.abs
import kotlin.math.log2
import kotlin.math.pow
import kotlin.math.roundToLong
import java.util.Locale

@Composable
fun ThroughputAreaChart(samples: List<FfiTrafficPoint>) {
    val colors = LocalSurgeColors.current
    val paths = remember { List(4) { Path() } }
    val end = samples.lastOrNull()?.timestampMs ?: 0L
    val window = remember(samples) { samples.filter { it.timestampMs >= end - 60_000L } }
    val maximum = window.maxOfOrNull { maxOf(it.downloadBps, it.uploadBps).toDouble() } ?: 0.0
    val axis = 2.0.pow(ceil(log2(maximum.coerceAtLeast(65_536.0))))
    val hasSamples = window.isNotEmpty()
    var position by remember(hasSamples) { mutableStateOf<Float?>(null) }
    val focused = position?.let { fraction ->
        val time = end - ((1.0 - fraction) * 60_000).roundToLong()
        window.minByOrNull { abs(it.timestampMs - time) }
    }
    val gestures = if (hasSamples) Modifier
        .pointerInput(Unit) {
            detectTapGestures { position = if (position == null) (it.x / size.width).coerceIn(0f, 1f) else null }
        }
        .pointerInput(Unit) {
            detectHorizontalDragGestures(onDragEnd = { position = null }, onDragCancel = { position = null }) { change, _ ->
                position = (change.position.x / size.width).coerceIn(0f, 1f)
            }
        } else Modifier
    Row(Modifier.fillMaxWidth().height(128.dp)) {
        Canvas(Modifier.weight(1f).fillMaxHeight()
            .semantics { contentDescription = "最近 60 秒上传与下载速率" }
            .then(gestures)
            .drawWithCache {
                val bottom = size.height - 7.dp.toPx()
                val top = 7.dp.toPx()
                val chartHeight = bottom - top
                fun mapX(time: Long) = size.width * ((time - end + 60_000L) / 60_000f)
                fun build(stroke: Path, area: Path, rate: (FfiTrafficPoint) -> ULong) {
                    stroke.reset()
                    area.reset()
                    window.forEachIndexed { index, point ->
                        val x = mapX(point.timestampMs)
                        val y = bottom - (rate(point).toDouble() / axis).toFloat() * chartHeight
                        if (index == 0) {
                            stroke.moveTo(x, y)
                            area.moveTo(x, bottom)
                        } else stroke.lineTo(x, y)
                        area.lineTo(x, y)
                    }
                    window.lastOrNull()?.let {
                        area.lineTo(mapX(it.timestampMs), bottom)
                        area.close()
                    }
                }
                val (down, downArea, up, upArea) = paths
                build(down, downArea, FfiTrafficPoint::downloadBps)
                build(up, upArea, FfiTrafficPoint::uploadBps)
                val downFill = Brush.verticalGradient(listOf(colors.download.copy(alpha = .30f), colors.download.copy(alpha = .02f)))
                val upFill = Brush.verticalGradient(listOf(colors.upload.copy(alpha = .26f), colors.upload.copy(alpha = .02f)))
                onDrawBehind {
                    repeat(3) { row ->
                        val y = top + chartHeight * row / 2
                        drawLine(colors.outline, Offset(0f, y), Offset(size.width, y))
                    }
                    drawPath(downArea, downFill)
                    drawPath(upArea, upFill)
                    drawPath(down, colors.download, style = Stroke(1.5.dp.toPx()))
                    drawPath(up, colors.upload, style = Stroke(1.5.dp.toPx()))
                    focused?.let { sample ->
                        val x = mapX(sample.timestampMs)
                        drawLine(colors.secondary, Offset(x, top), Offset(x, bottom))
                    }
                }
            }) {}
        Column(Modifier.padding(start = 8.dp).fillMaxHeight(),
            verticalArrangement = Arrangement.SpaceBetween, horizontalAlignment = Alignment.End) {
            repeat(3) { row -> SecondaryText(formatRate((axis * (2 - row) / 2).toULong())) }
        }
    }
    SecondaryText(focused?.let {
        val offset = String.format(Locale.getDefault(), "%.3f", (it.timestampMs - end) / 1000.0)
        "$offset 秒 · ↓ ${it.downloadBps} B/s · ↑ ${it.uploadBps} B/s"
    } ?: "60 秒前  ·  现在")
}
