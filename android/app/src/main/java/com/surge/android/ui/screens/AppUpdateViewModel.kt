package com.surge.android.ui.screens

import android.app.Application
import android.content.Context
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.surge.android.update.AndroidAppUpdater
import com.surge.android.update.AppUpdateException
import com.surge.android.update.AppUpdateInfo
import com.surge.android.update.DownloadProgress
import com.surge.android.update.InstallResult
import com.surge.android.update.VerifiedApk
import com.surge.android.update.canInstallApk
import com.surge.android.update.installApk
import com.surge.android.update.openUnknownAppSources
import com.surge.android.update.openUpdatePortal
import com.surge.android.update.updateOperation
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

internal data class AppUpdateUiState(
    val checking: Boolean = false,
    val update: AppUpdateInfo? = null,
    val progress: DownloadProgress? = null,
    val apk: VerifiedApk? = null,
    val installResult: InstallResult? = null,
    val canInstall: Boolean = false,
    val error: String? = null,
) {
    val busy: Boolean get() = checking || progress != null
}

internal class AppUpdateViewModel(application: Application) : AndroidViewModel(application) {
    private val updater = AndroidAppUpdater(application)
    private val mutableState = MutableStateFlow(AppUpdateUiState())
    private var downloadJob: Job? = null
    val state = mutableState.asStateFlow()

    fun checkForUpdate() {
        if (state.value.busy) return
        mutableState.value = AppUpdateUiState(checking = true)
        viewModelScope.launch {
            try {
                mutableState.value = AppUpdateUiState(update = updater.checkForUpdate())
            } catch (error: AppUpdateException) {
                ensureActive()
                mutableState.value = AppUpdateUiState(error = error.message)
            } finally {
                mutableState.update { it.copy(checking = false) }
            }
        }
    }

    fun download() {
        val current = state.value
        val update = current.update ?: return
        if (current.busy || !update.updateAvailable) return
        mutableState.value = AppUpdateUiState(update = update, progress = DownloadProgress(0, null))
        downloadJob = viewModelScope.launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                var lastProgressReport = System.nanoTime()
                val apk = updater.downloadAndVerifyApk(update) { progress ->
                    val now = System.nanoTime()
                    if (progress.downloaded == 0L || progress.downloaded == progress.total ||
                        now - lastProgressReport >= 100_000_000
                    ) {
                        lastProgressReport = now
                        mutableState.update { it.copy(progress = progress) }
                    }
                }
                mutableState.value = AppUpdateUiState(update = update, apk = apk)
            } catch (error: AppUpdateException) {
                ensureActive()
                mutableState.value = AppUpdateUiState(update = update, error = error.message)
            } finally {
                mutableState.update { it.copy(progress = null) }
            }
        }
    }

    fun cancelDownload() {
        downloadJob?.cancel()
    }

    fun install(context: Context) {
        val current = state.value
        val apk = current.apk ?: return
        try {
            if (!updateOperation("无法读取已校验的 APK 缓存。") { apk.file.isFile }) {
                mutableState.value = AppUpdateUiState(update = current.update, error = "APK 缓存已失效，请重新下载。")
                return
            }
            val result = installApk(context, apk.file)
            mutableState.value = current.copy(installResult = result, error = null)
        } catch (error: AppUpdateException) {
            val result = InstallResult.Failed(error.message ?: "无法打开系统 APK 安装器。")
            mutableState.value = current.copy(installResult = result, error = null)
        }
    }

    fun refreshInstallPermission(context: Context) {
        try {
            val allowed = canInstallApk(context)
            mutableState.update { it.copy(canInstall = allowed) }
        } catch (error: AppUpdateException) {
            mutableState.update { it.copy(canInstall = false, error = error.message) }
        }
    }

    fun openInstallSettings(context: Context) {
        showActionError { openUnknownAppSources(context) }
    }

    fun openPortal(context: Context) {
        showActionError { openUpdatePortal(context) }
    }

    private fun showActionError(action: () -> Unit) {
        val message = try {
            action()
            null
        } catch (error: AppUpdateException) {
            error.message
        }
        mutableState.update { it.copy(error = message) }
    }
}
