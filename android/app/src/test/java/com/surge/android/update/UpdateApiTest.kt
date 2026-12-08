package com.surge.android.update

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.URI
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

class UpdateApiTest {
    @get:Rule val temporaryFolder = TemporaryFolder()
    private lateinit var origin: LoopbackServer
    private lateinit var oss: LoopbackServer
    private lateinit var base: URI
    private lateinit var ossBase: URI
    private val payload = "abc".encodeToByteArray()
    private val sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    private val md5 = "900150983cd24fb0d6963f7d28e17f72"
    private val testToken = "unit-test-token"
    private val requests = ConcurrentLinkedQueue<ReceivedRequest>()

    @Before
    fun startServers() {
        origin = LoopbackServer { requests.add(it) }
        oss = LoopbackServer { requests.add(it) }
        base = URI("https://updates.example.test:${origin.port}")
        ossBase = URI("https://bucket.oss.example.test:${oss.port}")
    }

    @After
    fun stopServers() {
        origin.close()
        oss.close()
    }

    @Test
    fun checkAuthenticatesWithTeamHeader() {
        origin.respond("/checkVersion", """{"update_available":false}""".encodeToByteArray())

        val update = check(api(" \t$testToken\r\n"))

        assertFalse(update.updateAvailable)
        val request = requests.single()
        assertEquals(testToken, request.token)
        assertEquals(null, request.authorization)
        assertTrue(request.uri.rawQuery.contains("owner=admin"))
    }

    @Test
    fun blankTokenFailsBeforeMakingARequest() {
        val error = assertThrows(AppUpdateException::class.java) {
            check(api(""))
        }

        assertTrue(error.message.orEmpty().contains("TEAM_UPDATE_TOKEN"))
        assertTrue(requests.isEmpty())
    }

    @Test
    fun rejectsNonVisibleAsciiTokenBeforeMakingARequest() {
        for (token in listOf("a b", "a\tb", "a\rb", "a\nb", "a\u0000b", "a\u007Fb", "a令牌b")) {
            val error = assertThrows(AppUpdateException::class.java) { check(api(token)) }
            assertTrue(error.message.orEmpty().contains("格式无效"))
        }
        assertTrue(requests.isEmpty())
    }

    @Test
    fun crossHostRedirectOmitsCredentialsAndVerifiesApk() {
        origin.redirect("/download", 302, "$ossBase/surge-0.2.0.apk?signature=abc%2Bdef")
        oss.respond(
            "/surge-0.2.0.apk", payload,
            headers = mapOf("ETag" to "\"$md5\"", "Content-MD5" to "kAFQmDzST7DWlj99KOF/cg=="),
        )
        val file = temporaryFolder.newFile()
        val progress = mutableListOf<DownloadProgress>()

        val fingerprint = download(update(sha256, md5), file, progress::add)

        assertEquals(sha256, fingerprint)
        assertArrayEquals(payload, file.readBytes())
        assertEquals(DownloadProgress(0, 3), progress.first())
        assertEquals(DownloadProgress(3, 3), progress.last())
        assertEquals(
            listOf(
                ReceivedRequest(URI("/download"), testToken, null),
                ReceivedRequest(URI("/surge-0.2.0.apk?signature=abc%2Bdef"), null, null),
            ),
            requests.toList(),
        )
    }

    @Test
    fun failsIfJsonSha256DoesNotMatch() {
        origin.respond("/download", payload)
        val error = assertThrows(AppUpdateException::class.java) {
            download(update(sha256 = "0".repeat(64)))
        }

        assertTrue(error.message.orEmpty().contains("SHA-256"))
    }

    @Test
    fun failsIfJsonMd5DoesNotMatchEvenWhenETagMatches() {
        origin.respond("/download", payload, headers = mapOf("ETag" to "\"$md5\""))
        val error = assertThrows(AppUpdateException::class.java) {
            download(update(md5 = "0".repeat(32)))
        }

        assertTrue(error.message.orEmpty().contains("MD5"))
    }

    @Test
    fun failsIfResponseMd5DoesNotMatch() {
        origin.respond(
            "/download", payload,
            headers = mapOf("ETag" to "\"$md5-2\"", "Content-MD5" to "AAAAAAAAAAAAAAAAAAAAAA=="),
        )
        val error = assertThrows(AppUpdateException::class.java) {
            download()
        }

        assertTrue(error.message.orEmpty().contains("MD5"))
    }

    @Test
    fun failsIfApkIsShorterThanContentLength() {
        origin.respond("/download", payload, contentLength = payload.size + 1)

        val error = assertThrows(AppUpdateException::class.java) {
            download()
        }
        assertTrue(error.message.orEmpty().contains("Content-Length"))
    }

    @Test
    fun supportsFiveRedirectsAndKeepsTokenOnSameOrigin() {
        origin.redirect("/download", 301, "/hop-1")
        origin.redirect("/hop-1", 302, "/hop-2")
        origin.redirect("/hop-2", 303, "/hop-3")
        origin.redirect("/hop-3", 307, "/hop-4")
        origin.redirect("/hop-4", 308, "/apk")
        origin.respond("/apk", payload)

        assertEquals(sha256, download())
        assertEquals(6, requests.size)
        assertTrue(requests.all { it.token == testToken && it.authorization == null })
    }

    @Test
    fun stripsTokenOnSameHostWithAnotherPortAndKeepsItOffAfterReturn() {
        val otherPort = "https://${base.host}:${oss.port}"
        origin.redirect("/download", 302, "$otherPort/other-port")
        oss.redirect("/other-port", 302, "$base/apk")
        origin.respond("/apk", payload)

        assertEquals(sha256, download())
        assertEquals(listOf("/download", "/other-port", "/apk"), requests.map { it.uri.path })
        assertEquals(listOf(testToken, null, null), requests.map { it.token })
    }

    @Test
    fun initialOffOriginDownloadNeverSendsTokenEvenAfterReturn() {
        oss.redirect("/download", 302, "$base/apk")
        origin.respond("/apk", payload)

        assertEquals(sha256, download(update().copy(downloadUrl = "$ossBase/download")))
        assertEquals(listOf("/download", "/apk"), requests.map { it.uri.path })
        assertTrue(requests.all { it.token == null })
    }

    @Test
    fun queryOnlyRedirectPreservesApkPath() {
        origin.redirect("/download", 302, "/nested/surge-0.2.0.apk?old=1")
        origin.redirect("/nested/surge-0.2.0.apk?old=1", 302, "?sig=new")
        origin.respond("/nested/surge-0.2.0.apk?sig=new", payload)

        assertEquals(sha256, download())
        assertEquals("/nested/surge-0.2.0.apk?sig=new", requests.last().uri.toString())
    }

    @Test
    fun refusesToFollowASixthRedirect() {
        origin.redirect("/download", 302, "/download")

        val error = assertThrows(AppUpdateException::class.java) {
            download()
        }

        assertTrue(error.message.orEmpty().contains("重定向次数"))
        assertEquals(6, requests.size)
    }

    @Test
    fun refusesInsecureRedirectBeforeOpeningConnection() {
        origin.redirect("/download", 302, "http://bucket.oss.example.test:${oss.port}/apk")
        oss.respond("/apk", payload)

        val error = assertThrows(AppUpdateException::class.java) {
            download()
        }

        assertTrue(error.message.orEmpty().contains("HTTPS"))
        assertEquals(1, requests.size)
    }

    @Test
    fun validatesBaseInitialDownloadAndRedirectHostsBeforeConnection() {
        val insecureBase = URI("http://${base.authority}")
        val outsideBase = URI("https://evil-aliyuncs.com:${origin.port}")
        for (invalidBase in listOf(insecureBase, outsideBase)) {
            assertThrows(AppUpdateException::class.java) { check(api(server = invalidBase)) }
        }
        val outsideDownload = "$outsideBase/apk"
        assertThrows(AppUpdateException::class.java) { download(update().copy(downloadUrl = outsideDownload)) }
        assertTrue(requests.isEmpty())

        origin.redirect("/download", 302, outsideDownload)
        val error = assertThrows(AppUpdateException::class.java) { download() }
        assertTrue(error.message.orEmpty().contains("允许列表"))
        assertEquals(listOf("/download"), requests.map { it.uri.path })
    }

    @Test
    fun explainsAuthorizationErrorsForChecksAndDownloads() {
        origin.respond("/checkVersion", byteArrayOf(), status = 401)
        origin.respond("/download", byteArrayOf(), status = 403)

        val checkError = assertThrows(AppUpdateException::class.java) { check() }
        val downloadError = assertThrows(AppUpdateException::class.java) { download() }
        assertTrue(checkError.message.orEmpty().contains("HTTP 401"))
        assertTrue(downloadError.message.orEmpty().contains("HTTP 403"))
        assertTrue(listOf(checkError, downloadError).all { it.message.orEmpty().contains("拒绝授权") })
    }

    @Test
    fun rejectsOversizedResponses() {
        origin.respond("/checkVersion", byteArrayOf(), contentLength = 1024 * 1024 + 1)
        origin.respond("/download", byteArrayOf(), contentLength = 512 * 1024 * 1024 + 1)

        val checkError = assertThrows(AppUpdateException::class.java) { check() }
        val apkError = assertThrows(AppUpdateException::class.java) { download() }
        assertTrue(checkError.message.orEmpty().contains("1 MiB"))
        assertTrue(apkError.message.orEmpty().contains("512 MiB"))
    }

    @Test
    fun capsCheckResponseEvenWithoutContentLength() {
        val server = UpdateApi(URI("https://updates.neo7.cn"), testToken) { url ->
            object : HttpURLConnection(url) {
                override fun connect() = Unit
                override fun disconnect() = Unit
                override fun usingProxy() = false
                override fun getResponseCode() = 200
                override fun getInputStream() = ByteArray(1024 * 1024 + 1).inputStream()
            }
        }
        val error = assertThrows(AppUpdateException::class.java) { check(server) }
        assertTrue(error.message.orEmpty().contains("1 MiB"))
    }

    @Test
    fun wrapsRuntimeFailuresAndPassesThroughCancellation() {
        val base = URI("https://updates.neo7.cn")
        for (failure in listOf(IllegalArgumentException(), SecurityException(), IllegalStateException())) {
            val error = assertThrows(AppUpdateException::class.java) {
                check(UpdateApi(base, testToken) { throw failure })
            }
            assertTrue(generateSequence(error.cause) { it.cause }.any { it === failure })
        }
        assertThrows(CancellationException::class.java) {
            check(UpdateApi(base, testToken) { throw CancellationException() })
        }
    }

    @Test
    fun cancellationDisconnectsTheConnectionDuringABlockedDownload() = runBlocking {
        val reading = CompletableDeferred<Unit>()
        val disconnected = CountDownLatch(1)
        val server = UpdateApi(base, testToken, allowsHost = { it == base.host }) { url ->
            object : HttpURLConnection(url) {
                override fun connect() = Unit
                override fun disconnect() = disconnected.countDown()
                override fun usingProxy() = false
                override fun getResponseCode() = 200
                override fun getInputStream() = object : InputStream() {
                    override fun read(): Int {
                        reading.complete(Unit)
                        check(disconnected.await(5, TimeUnit.SECONDS))
                        throw IOException("connection closed")
                    }
                }
            }
        }
        val file = temporaryFolder.newFile()
        val download = launch { server.downloadApk(update(), file) {} }
        withTimeout(3_000) {
            reading.await()
            download.cancelAndJoin()
        }
        assertTrue(download.isCancelled)
        assertEquals(0L, disconnected.count)
        assertEquals(0L, file.length())
    }

    private fun check(api: UpdateApi = api()) = runBlocking { api.checkForUpdate("surge", "admin", "0.1.0", "beta") }

    private fun download(
        update: AppUpdateInfo = update(),
        file: File = temporaryFolder.newFile(),
        progress: (DownloadProgress) -> Unit = {},
    ) = runBlocking { api().downloadApk(update, file, progress) }

    private fun api(token: String = testToken, server: URI = base) = UpdateApi(
        server, token, allowsHost = { it == base.host || it == ossBase.host },
    ) { logicalUrl ->
        // Keep production HTTPS validation in the test and use plain HTTP on the local wire.
        assertEquals("https", logicalUrl.protocol)
        URL("http", "127.0.0.1", logicalUrl.port, logicalUrl.file).openConnection(Proxy.NO_PROXY) as HttpURLConnection
    }

    private fun update(sha256: String? = null, md5: String? = null) = AppUpdateInfo(
        currentVersion = "0.1.0",
        latestVersion = "0.2.0",
        channel = "beta",
        updateAvailable = true,
        critical = false,
        changelog = null,
        downloadUrl = "$base/download",
        expectedSha256 = sha256,
        expectedMd5 = md5,
    )

    private class LoopbackServer(private val onRequest: (ReceivedRequest) -> Unit) : AutoCloseable {
        private val listener = ServerSocket().apply { bind(InetSocketAddress("127.0.0.1", 0)) }
        val port: Int get() = listener.localPort
        private val responses = ConcurrentHashMap<String, Response>()
        private val worker = thread(isDaemon = true, name = "update-test-http") {
            try {
                while (!listener.isClosed) listener.accept().use(::handle)
            } catch (error: SocketException) {
                if (!listener.isClosed) throw error
            }
        }

        fun redirect(path: String, status: Int, location: String) {
            respond(path, byteArrayOf(), status, mapOf("Location" to location))
        }

        fun respond(
            path: String,
            body: ByteArray,
            status: Int = 200,
            headers: Map<String, String> = emptyMap(),
            contentLength: Int = body.size,
        ) {
            responses[path] = Response(status, headers + ("Content-Length" to contentLength.toString()), body)
        }

        private fun handle(socket: Socket) {
            socket.soTimeout = 5000
            val input = socket.getInputStream().bufferedReader(Charsets.US_ASCII)
            val line = input.readLine() ?: return
            val uri = URI(line.split(' ')[1])
            val headers = generateSequence { input.readLine() }.takeWhile(String::isNotEmpty).associate {
                it.substringBefore(':').lowercase() to it.substringAfter(':').trim()
            }
            onRequest(ReceivedRequest(uri, headers["x-update-token"], headers["authorization"]))

            val response = responses[uri.toString()] ?: responses[uri.path] ?: Response(404, emptyMap(), byteArrayOf())
            val head = buildString {
                append("HTTP/1.1 ${response.status} Test\r\nConnection: close\r\n")
                response.headers.forEach { (key, value) -> append("$key: $value\r\n") }
                append("\r\n")
            }
            socket.getOutputStream().buffered().use {
                it.write(head.toByteArray(Charsets.US_ASCII))
                it.write(response.body)
            }
        }

        override fun close() {
            listener.close()
            worker.join(5000)
        }

        private data class Response(val status: Int, val headers: Map<String, String>, val body: ByteArray)
    }

    private data class ReceivedRequest(val uri: URI, val token: String?, val authorization: String?)
}
