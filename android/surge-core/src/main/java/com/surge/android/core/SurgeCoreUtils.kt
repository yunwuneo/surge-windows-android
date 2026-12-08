package com.surge.android.core

import java.util.Locale

private val byteUnits = listOf("B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB")

fun formatBytes(bytes: ULong): String {
    var amount = bytes.toDouble()
    var unit = 0
    while (amount >= 1024 && unit < byteUnits.lastIndex) {
        amount /= 1024
        unit++
    }
    val number = if (unit == 0) bytes.toString() else String.format(Locale.ROOT, "%.1f", amount)
    return "$number ${byteUnits[unit]}"
}

fun formatRate(bytesPerSecond: ULong): String = "${formatBytes(bytesPerSecond)}/s"
fun formatDelay(ms: ULong?): String = ms?.let { "$it ms" } ?: "超时"
fun formatDuration(ms: ULong): String = if (ms < 1000UL) "$ms ms" else
    String.format(Locale.ROOT, "%.1f s", ms.toDouble() / 1000)

fun formatRelativeTime(timestampMs: Long, now: Long = System.currentTimeMillis()): String {
    val seconds = ((now - timestampMs) / 1000L).coerceAtLeast(0L)
    return when {
        seconds < 60 -> "${seconds}秒前"
        seconds < 3600 -> "${seconds / 60}分钟前"
        seconds < 86400 -> "${seconds / 3600}小时前"
        else -> "${seconds / 86400}天前"
    }
}

fun isRejectPolicy(policy: String): Boolean = policy.equals("REJECT", ignoreCase = true) ||
    policy.startsWith("REJECT-", ignoreCase = true)

internal fun normalizeCaFingerprint(fingerprint: String): String =
    fingerprint.replace(":", "").trim().uppercase(Locale.ROOT)

fun parseModuleArguments(moduleText: String): Map<String, String> = buildMap {
    moduleText.removePrefix("\uFEFF").lineSequence().map(String::trim)
        .filter { it.startsWith("#!arguments") && !it.startsWith("#!arguments-desc") }
        .forEach { line ->
            val fields = line.removePrefix("#!arguments").trimStart('=').trim()
            var start = 0
            var parenthesisDepth = 0
            var quoted = false
            var escaped = false

            fun addArgument(end: Int) {
                val entry = fields.substring(start, end)
                val separator = entry.indexOf(':')
                if (separator < 0) return
                val name = entry.substring(0, separator).trim()
                if (name.isNotEmpty()) put(name, entry.substring(separator + 1).trim().removeSurrounding("\""))
            }

            fields.forEachIndexed { index, character ->
                when {
                    escaped -> escaped = false
                    character == '\\' -> escaped = true
                    character == '"' -> quoted = !quoted
                    !quoted && character == '(' -> parenthesisDepth++
                    !quoted && character == ')' -> parenthesisDepth = (parenthesisDepth - 1).coerceAtLeast(0)
                    !quoted && parenthesisDepth == 0 && character == ',' -> {
                        addArgument(index)
                        start = index + 1
                    }
                }
            }
            addArgument(fields.length)
        }
}
