package com.surge.android.update

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.File
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext

internal data class DownloadProgress(val downloaded: Long, val total: Long?)

internal class UpdateApi(
    private val base: URI,
    private val teamToken: String,
    private val allowsHost: (String) -> Boolean = ::isTrustedUpdateHost,
    private val openConnection: (URL) -> HttpURLConnection = { it.openConnection() as HttpURLConnection },
) {
    suspend fun checkForUpdate(appName: String, owner: String, version: String, channel: String): AppUpdateInfo =
        networkRequest("无法连接更新服务器，请检查网络后重试。") {
            val origin = requireHttpsUri(base.toString(), allowsHost)
            val token = requireToken()
            val uri = buildCheckUrl(origin, appName, owner, version, channel)
            connect(uri, token) { connection ->
                requireSuccessfulResponse(connection.responseCode, "检查更新")
                parseUpdateResponse(receiveCheckResponse(connection), version, channel, allowsHost)
            }
        }

    suspend fun downloadApk(
        update: AppUpdateInfo,
        destination: File,
        onProgress: (DownloadProgress) -> Unit,
    ): String = networkRequest("下载 APK 失败，请检查网络或存储空间后重试。") {
        val origin = requireHttpsUri(base.toString(), allowsHost)
        val token = requireToken()
        var uri = requireHttpsUri(update.downloadUrl ?: throw AppUpdateException("缺少 APK 下载地址。"), allowsHost)
        var leftOrigin = false
        for (redirects in 0..MAX_REDIRECTS) {
            leftOrigin = leftOrigin || !origin.hasSameOrigin(uri)
            val sha256 = connect(uri, token.takeUnless { leftOrigin }) { connection ->
                val status = connection.responseCode
                if (status in redirectStatuses) {
                    if (redirects == MAX_REDIRECTS) throw AppUpdateException("APK 下载重定向次数过多。")
                    val location = connection.getHeaderField("Location")?.trim()?.takeIf(String::isNotEmpty)
                        ?: throw AppUpdateException("APK 下载重定向缺少目标地址。")
                    uri = resolveRedirect(uri, location)
                    null
                } else {
                    requireSuccessfulResponse(status, "下载 APK")
                    receiveApk(connection, update, destination, onProgress)
                }
            }
            if (sha256 != null) return@networkRequest sha256
        }
        throw AppUpdateException("APK 下载重定向次数过多。")
    }

    private fun <T> Request.connect(uri: URI, token: String?, response: (HttpURLConnection) -> T): T {
        ensureActive()
        return useConnection(openConnection(uri.toURL())) { connection ->
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = 15_000
            connection.readTimeout = 30_000
            connection.requestMethod = "GET"
            connection.setRequestProperty("Accept-Encoding", "identity")
            token?.let { connection.setRequestProperty("X-Update-Token", it) }
            ensureActive()
            response(connection)
        }
    }

    private fun requireToken(): String {
        val token = teamToken.trim()
        if (token.isEmpty()) throw AppUpdateException("当前构建未注入 TEAM_UPDATE_TOKEN，无法使用应用更新。")
        if (token.any { it !in '\u0021'..'\u007E' }) {
            throw AppUpdateException("当前构建注入的 TEAM_UPDATE_TOKEN 格式无效。")
        }
        return token
    }

    private fun requireSuccessfulResponse(status: Int, action: String) {
        if (status == HttpURLConnection.HTTP_UNAUTHORIZED || status == HttpURLConnection.HTTP_FORBIDDEN) {
            throw AppUpdateException("$action 失败（HTTP $status）。更新服务器拒绝授权，请联系管理员确认更新令牌与访问权限。")
        }
        if (status != HttpURLConnection.HTTP_OK) throw AppUpdateException("$action 失败（HTTP $status）。")
    }

    private fun resolveRedirect(current: URI, location: String): URI {
        if (location.startsWith('?')) {
            return requireHttpsUri(current.toString().substringBefore('#').substringBefore('?') + location, allowsHost)
        }
        val resolved = try {
            current.resolve(location)
        } catch (_: IllegalArgumentException) {
            throw AppUpdateException("APK 下载重定向地址格式无效。")
        }
        return requireHttpsUri(resolved.toString(), allowsHost)
    }

    private fun Request.receiveCheckResponse(connection: HttpURLConnection): String {
        if (connection.contentLengthLong > MAX_CHECK_BYTES) throw AppUpdateException(CHECK_TOO_LARGE)
        val output = ByteArrayOutputStream()
        connection.inputStream.use { input ->
            val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
            while (true) {
                ensureActive()
                val count = input.read(buffer)
                if (count == -1) break
                if (output.size() + count > MAX_CHECK_BYTES) throw AppUpdateException(CHECK_TOO_LARGE)
                output.write(buffer, 0, count)
            }
        }
        return output.toString(Charsets.UTF_8.name())
    }

    private fun Request.receiveApk(
        connection: HttpURLConnection,
        update: AppUpdateInfo,
        destination: File,
        onProgress: (DownloadProgress) -> Unit,
    ): String {
        val length = connection.getHeaderField("Content-Length")?.let { value ->
            value.trim().toLongOrNull()?.takeIf { it >= 0 }
                ?: throw AppUpdateException("APK 响应头中的 Content-Length 格式无效。")
        }
        if (length != null && length > MAX_APK_BYTES) throw AppUpdateException(APK_TOO_LARGE)
        val md5Checks = listOfNotNull(
            update.expectedMd5,
            md5FromETag(connection.getHeaderField("ETag")),
            connection.getHeaderField("Content-MD5")?.let(::md5FromContentHeader),
        )
        val sha256 = MessageDigest.getInstance("SHA-256")
        val md5 = MessageDigest.getInstance("MD5")
        var downloaded = 0L
        onProgress(DownloadProgress(downloaded, length))
        connection.inputStream.use { input ->
            destination.outputStream().buffered().use { output ->
                val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
                while (true) {
                    ensureActive()
                    val count = input.read(buffer)
                    if (count == -1) break
                    ensureActive()
                    downloaded += count
                    if (downloaded > MAX_APK_BYTES) throw AppUpdateException(APK_TOO_LARGE)
                    if (length != null && downloaded > length) throw AppUpdateException(LENGTH_MISMATCH)
                    output.write(buffer, 0, count)
                    sha256.update(buffer, 0, count)
                    md5.update(buffer, 0, count)
                    onProgress(DownloadProgress(downloaded, length))
                }
            }
        }
        if (length != null && downloaded != length) throw AppUpdateException(LENGTH_MISMATCH)
        val sha256Hex = sha256.digest().toHex()
        val md5Hex = md5.digest().toHex()
        if (update.expectedSha256?.trim()?.equals(sha256Hex, ignoreCase = true) == false) {
            throw AppUpdateException("APK 的 SHA-256 校验失败。")
        }
        if (md5Checks.any { !it.trim().equals(md5Hex, ignoreCase = true) }) {
            throw AppUpdateException("APK 的 MD5 校验失败。")
        }
        return sha256Hex
    }

    private suspend fun <T> networkRequest(failureMessage: String, block: Request.() -> T): T =
        withContext(Dispatchers.IO) {
            updateOperation(failureMessage) {
                suspendCancellableCoroutine { continuation ->
                    val request = Request(continuation.context)
                    continuation.invokeOnCancellation { request.cancel() }
                    continuation.resumeWith(runCatching { request.block() })
                }
            }
        }

    private class Request(private val context: CoroutineContext) {
        private val activeConnection = AtomicReference<HttpURLConnection?>()

        fun ensureActive() = context.ensureActive()

        fun <T> useConnection(connection: HttpURLConnection, block: (HttpURLConnection) -> T): T {
            activeConnection.set(connection)
            return Closeable { activeConnection.getAndSet(null)?.disconnect() }.use { block(connection) }
        }

        fun cancel() {
            val connection = activeConnection.getAndSet(null) ?: return
            // Disconnect off the caller's thread because a connection may block while closing.
            Dispatchers.IO.dispatch(EmptyCoroutineContext) { runCatching { connection.disconnect() } }
        }
    }

    private companion object {
        const val MAX_REDIRECTS = 5
        const val MAX_CHECK_BYTES = 1024 * 1024
        const val MAX_APK_BYTES = 512L * 1024 * 1024
        const val CHECK_TOO_LARGE = "检查更新响应超过 1 MiB 大小上限。"
        const val APK_TOO_LARGE = "APK 超过 512 MiB 大小上限。"
        const val LENGTH_MISMATCH = "APK 大小与服务器声明的 Content-Length 不一致。"
        val redirectStatuses = setOf(301, 302, 303, 307, 308)
    }
}
