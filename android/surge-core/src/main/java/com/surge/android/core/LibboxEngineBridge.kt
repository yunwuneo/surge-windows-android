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
            Log.e("SurgeLibbox", "checkConfig failed: ${sanitizeError(error)}")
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
            Log.e("SurgeLibbox", "startBox failed: ${sanitizeError(error)}")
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

    private fun sanitizeError(error: Throwable): String =
        "${error.javaClass.simpleName}: ${error.message.orEmpty()}"
            .replace(Regex("[0-9a-fA-F]{32,}"), "<redacted>")
            .take(240)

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

    private companion object {
        private val setupLock = Any()
        private var initialized = false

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
