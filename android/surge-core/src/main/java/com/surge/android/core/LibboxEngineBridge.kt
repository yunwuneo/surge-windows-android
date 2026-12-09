package com.surge.android.core

import android.content.Context
import android.util.Log
import io.nekohasekai.libbox.BoxService
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.SetupOptions
import uniffi.surge_uniffi.LibboxBridgeCallback
import uniffi.surge_uniffi.PlatformCallbackException
import java.io.File

internal class LibboxEngineBridge(
    private val context: Context,
    private val platform: LibboxPlatformAdapter,
) : LibboxBridgeCallback {
    private enum class State { IDLE, STARTING, RUNNING, STOPPING }
    private val boxLock = Any()
    private var state = State.IDLE
    private var activeService: BoxService? = null
    private var lastError: String? = null

    override fun isAvailable(): Boolean = kernelVersion() != null

    override fun kernelVersion(): String? = try {
        setup(context)
        Libbox.version()
    } catch (_: Exception) {
        null
    } catch (_: LinkageError) {
        null
    }

    override fun checkConfig(configJson: String) {
        try {
            setup(context)
            Libbox.checkConfig(configJson)
        } catch (error: Exception) {
            Log.e("SurgeLibbox", "checkConfig failed: ${error.javaClass.simpleName}")
            throw PlatformCallbackException.ConfigInvalid("libbox could not validate the compiled configuration: ${sanitizeError(error)}")
        } catch (error: LinkageError) {
            Log.e("SurgeLibbox", "checkConfig linkage failed: ${error.javaClass.simpleName}")
            throw PlatformCallbackException.Failed("libbox native library is unavailable.")
        }
    }

    override fun startBox(configJson: String) = synchronized(boxLock) {
        if (state != State.IDLE) throw PlatformCallbackException.BoxServiceException("libbox is already active.")
        state = State.STARTING
        lastError = null
        try {
            setup(context)
            val service = Libbox.newService(configJson, platform)
            activeService = service
            service.start()
            state = State.RUNNING
        } catch (error: Exception) {
            Log.e("SurgeLibbox", "startBox failed: ${error.javaClass.simpleName}")
            throw failStart(error)
        } catch (error: LinkageError) {
            Log.e("SurgeLibbox", "startBox linkage failed: ${error.javaClass.simpleName}")
            throw failStart(error)
        }
    }

    private fun failStart(cause: Throwable? = null): PlatformCallbackException {
        runCatching { activeService?.close() }
        runCatching { platform.closeTun() }
        runCatching { platform.stopMonitor() }
        activeService = null
        state = State.IDLE
        val detail = cause?.let(::sanitizeError)
        val message = if (detail.isNullOrBlank()) {
            "libbox failed to start. Check VPN authorization, the allowed apps and the active profile."
        } else {
            "libbox failed to start: $detail"
        }
        lastError = message
        return PlatformCallbackException.BoxServiceException(message)
    }

    override fun stopBox() {
        synchronized(boxLock) {
            if (state == State.IDLE) return
            state = State.STOPPING
            try {
                try {
                    activeService?.close()
                } finally {
                    platform.closeTun()
                }
            } catch (_: Exception) {
                val message = "libbox failed to stop cleanly."
                lastError = message
                throw PlatformCallbackException.BoxServiceException(message)
            } finally {
                activeService = null
                state = State.IDLE
            }
        }
    }

    override fun isRunning() = synchronized(boxLock) { state == State.RUNNING }
    override fun lastExitError() = synchronized(boxLock) { lastError }
    override fun resetNetwork() = control("reset the network", BoxService::resetNetwork)
    override fun pause() = control("pause", BoxService::pause)
    override fun wake() = control("wake", BoxService::wake)

    private fun control(operation: String, action: (BoxService) -> Unit) {
        synchronized(boxLock) {
            val active = activeService ?: return
            try {
                action(active)
            } catch (_: Exception) {
                throw PlatformCallbackException.BoxServiceException("libbox could not $operation.")
            }
        }
    }

    internal companion object {
        private const val MAX_ERROR_LENGTH = 8192
        private const val REDACTION_LOOKAHEAD = 128
        private val url = Regex("""[a-zA-Z][a-zA-Z0-9+.-]*+://[^\s"'<>]++""")
        private val uuid = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        private val privateKey = Regex("""-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)""")
        private val sshHostKey = Regex("""(?i)(host key mismatch,\s*server send\s+)\S+\s+[A-Za-z0-9+/=_-]+""")
        private val longBase64 = Regex("(?<![A-Za-z0-9_+/-])[A-Za-z0-9_+/-]{40,}={0,2}(?![A-Za-z0-9_+/-])")
        private val longHex = Regex("[0-9a-fA-F]{32,}")
        private val setupLock = Any()
        private var initialized = false

        internal fun sanitizeError(error: Throwable): String {
            val raw = "${error.javaClass.simpleName}: ${error.message.orEmpty()}"
            val truncated = raw.length > MAX_ERROR_LENGTH
            val window = if (truncated) {
                raw.take(MAX_ERROR_LENGTH + REDACTION_LOOKAHEAD)
            } else {
                raw
            }
            val redacted = window
                .replace(privateKey, "<redacted-private-key>")
                .replace(sshHostKey, "$1<redacted>")
                .replace(url, "<redacted-url>")
                .replace(uuid, "<redacted>")
                .replace(longBase64, "<redacted>")
                .replace(longHex, "<redacted>")
            if (!truncated && redacted.length <= MAX_ERROR_LENGTH) {
                return redacted
            }
            val limit = (MAX_ERROR_LENGTH - 1).coerceAtMost(redacted.length)
            val boundary = redacted.lastIndexOfAny(charArrayOf(' ', '\t', '\n', '\r'), limit)
            val cutoff = if (boundary > limit / 2) boundary else limit
            return redacted.substring(0, cutoff).trimEnd() + "…"
        }

        fun setup(context: Context) = synchronized(setupLock) {
            if (initialized) return@synchronized
            val base = File(context.filesDir, "libbox").apply { mkdirs() }
            Libbox.setup(SetupOptions().apply {
                basePath = base.absolutePath
                workingPath = File(base, "work").apply { mkdirs() }.absolutePath
                tempPath = File(context.cacheDir, "libbox").apply { mkdirs() }.absolutePath
                fixAndroidStack = true
            })
            initialized = true
        }
    }
}
