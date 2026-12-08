package com.surge.android.update

import kotlinx.coroutines.CancellationException
import org.json.JSONException
import org.json.JSONObject
import java.io.IOException
import java.net.URI
import java.net.URISyntaxException
import java.net.URLEncoder
import java.util.Base64
import java.util.Locale

internal data class AppUpdateInfo(
    val currentVersion: String,
    val latestVersion: String?,
    val channel: String,
    val updateAvailable: Boolean,
    val critical: Boolean,
    val changelog: String?,
    val downloadUrl: String?,
    val expectedSha256: String?,
    val expectedMd5: String?,
)

internal class AppUpdateException(message: String, cause: Throwable? = null) : IOException(message, cause)

internal inline fun <T> updateOperation(failureMessage: String, operation: () -> T): T = try {
    operation()
} catch (error: CancellationException) {
    throw error
} catch (error: AppUpdateException) {
    throw error
} catch (error: Exception) {
    throw AppUpdateException(failureMessage, error)
}

internal fun buildCheckUrl(base: URI, appName: String, owner: String, version: String, channel: String): URI {
    val query = listOf(
        "app_name" to appName,
        "owner" to owner,
        "version" to version,
        "channel" to channel,
        "platform" to "android",
        "arch" to "universal",
        "updater" to "manual",
    ).joinToString("&") { (key, value) -> "$key=${URLEncoder.encode(value, "UTF-8")}" }
    return base.resolve("/checkVersion?$query")
}

internal fun parseUpdateResponse(
    body: String,
    currentVersion: String,
    channel: String,
    allowsHost: (String) -> Boolean = ::isTrustedUpdateHost,
): AppUpdateInfo {
    try {
        val json = JSONObject(body)
        val available = json.getBoolean("update_available")
        val downloadUrl = sequenceOf("update_url_apk", "update_url", "url")
            .mapNotNull { json.optionalString(it)?.trim() }.firstOrNull()
        val downloadUri = if (available) {
            requireHttpsUri(downloadUrl ?: throw AppUpdateException("更新服务器未提供 APK 下载地址。"), allowsHost)
        } else {
            downloadUrl?.let(::httpsUriOrNull)?.takeIf { allowsHost(it.host) }
        }
        val latestVersion = json.optionalString("version")?.trim() ?: downloadUri?.let(::versionFromApkPath)

        val hashes = json.optJSONObject("hashes")
        if (hashes == null && !json.isNull("hashes")) {
            throw AppUpdateException("更新服务器返回的 hashes 格式无效。")
        }
        return AppUpdateInfo(
            currentVersion = currentVersion,
            latestVersion = latestVersion,
            channel = channel,
            updateAvailable = available,
            critical = json.optBoolean("critical"),
            changelog = json.optionalString("changelog"),
            downloadUrl = downloadUrl.takeIf { available },
            expectedSha256 = json.optionalHash("sha256", hashes, sha256Pattern),
            expectedMd5 = json.optionalHash("md5", hashes, md5Pattern),
        )
    } catch (_: JSONException) {
        throw AppUpdateException("更新服务器返回的 JSON 格式无效。")
    }
}

internal fun requireHttpsUri(value: String, allowsHost: (String) -> Boolean = ::isTrustedUpdateHost): URI {
    val uri = httpsUriOrNull(value) ?: throw AppUpdateException("更新地址必须使用有效的 HTTPS 链接。")
    if (!allowsHost(uri.host)) throw AppUpdateException("更新地址的主机不在允许列表中。")
    return uri
}

internal fun isTrustedUpdateHost(host: String): Boolean =
    host.equals("updates.neo7.cn", ignoreCase = true) || host.endsWith(".aliyuncs.com", ignoreCase = true)

internal fun URI.hasSameOrigin(other: URI): Boolean =
    scheme.equals(other.scheme, ignoreCase = true) && host.equals(other.host, ignoreCase = true) &&
        httpsPort() == other.httpsPort()

private fun URI.httpsPort(): Int = if (port == -1) 443 else port

internal fun updateApkFilename(version: String?): String {
    val safeVersion = version?.replace(unsafeFilenameCharacters, "_")?.take(100) ?: "update"
    return "surge-$safeVersion.apk"
}

internal fun md5FromETag(value: String?): String? =
    value?.trim()?.removeSurrounding("\"")?.takeIf(md5Pattern::matches)?.lowercase()

internal fun md5FromContentHeader(value: String): String {
    val encoded = value.trim()
    return md5FromETag(encoded) ?: try {
        val bytes = Base64.getDecoder().decode(encoded)
        if (bytes.size != 16) throw IllegalArgumentException()
        bytes.toHex()
    } catch (_: IllegalArgumentException) {
        throw AppUpdateException("APK 响应头中的 Content-MD5 格式无效。")
    }
}

internal fun ByteArray.toHex() = joinToString("") { "%02x".format(Locale.ROOT, it) }

private val sha256Pattern = Regex("[0-9a-fA-F]{64}")
private val md5Pattern = Regex("[0-9a-fA-F]{32}")
private val unsafeFilenameCharacters = Regex("[^A-Za-z0-9.+-]")
private val apkVersionPattern = Regex(
    """(?:^|[^\d.])(\d+\.\d+\.\d+(?:-[0-9a-z]+(?:[.-][0-9a-z]+)*)?(?:\+[0-9a-z]+(?:[.-][0-9a-z]+)*)?)(?:$|[^\d.])""",
    RegexOption.IGNORE_CASE,
)

private fun versionFromApkPath(uri: URI): String? {
    val filename = uri.path.substringAfterLast('/')
    val stem = if (filename.endsWith(".apk", ignoreCase = true)) filename.dropLast(4) else filename
    return apkVersionPattern.find(stem.removeSuffix("-android-universal"))?.groupValues?.get(1)
}

private fun httpsUriOrNull(value: String): URI? = try {
    URI(value).takeIf {
        "https".equals(it.scheme, ignoreCase = true) && it.host != null && it.rawUserInfo == null &&
            (it.port == -1 || it.port in 1..65535)
    }
} catch (_: URISyntaxException) {
    null
}

private fun JSONObject.optionalString(key: String): String? =
    (opt(key) as? String)?.takeIf(String::isNotBlank)

private fun JSONObject.optionalHash(key: String, hashes: JSONObject?, pattern: Regex): String? {
    val label = key.uppercase(Locale.ROOT)
    fun validated(value: Any?): String? {
        if (value == null || value === JSONObject.NULL) return null
        val hash = (value as? String)?.trim()
        if (hash.isNullOrEmpty() && value is String) return null
        if (hash == null || !pattern.matches(hash)) {
            throw AppUpdateException("更新服务器返回的 $label 校验值格式无效。")
        }
        return hash.lowercase(Locale.ROOT)
    }

    val topLevel = validated(opt(key))
    val nested = validated(hashes?.opt(key))
    if (topLevel != null && nested != null && topLevel != nested) {
        throw AppUpdateException("更新服务器返回了互相冲突的 $label 校验值。")
    }
    return topLevel ?: nested
}
