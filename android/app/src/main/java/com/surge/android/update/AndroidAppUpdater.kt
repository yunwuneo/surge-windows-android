package com.surge.android.update

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.annotation.RequiresApi
import androidx.core.content.FileProvider
import androidx.core.content.pm.PackageInfoCompat
import com.surge.android.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.Closeable
import java.io.File
import java.net.URI
import java.nio.file.Files
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.security.MessageDigest

internal data class VerifiedApk(val file: File, val sha256: String)

internal class AndroidAppUpdater(private val context: Context) {
    private val api by lazy { UpdateApi(URI(BuildConfig.UPDATE_API_BASE), BuildConfig.TEAM_UPDATE_TOKEN) }

    suspend fun checkForUpdate(): AppUpdateInfo = updateOperation("无法检查应用更新，请稍后重试。") {
        api.checkForUpdate(
            BuildConfig.UPDATE_APP_NAME,
            BuildConfig.UPDATE_OWNER,
            BuildConfig.VERSION_NAME,
            BuildConfig.UPDATE_CHANNEL,
        )
    }

    suspend fun downloadAndVerifyApk(
        updateInfo: AppUpdateInfo,
        onProgress: (DownloadProgress) -> Unit,
    ): VerifiedApk = withContext(Dispatchers.IO) {
        updateOperation("无法校验或保存 APK，请检查存储空间后重试。") {
            downloadMutex.withLock {
                if (!updateInfo.updateAvailable) throw AppUpdateException("没有可下载的应用更新。")
                val staging = File(context.cacheDir, "updates-staging")
                val directory = File(context.cacheDir, "updates")
                val part = File(staging, "download.part").toPath()
                val stagedApk = File(staging, "download.apk").toPath()
                val apk = File(directory, updateApkFilename(updateInfo.latestVersion))

                Closeable {
                    try {
                        Files.deleteIfExists(part)
                    } finally {
                        Files.deleteIfExists(stagedApk)
                    }
                }.use {
                    Files.createDirectories(staging.toPath())
                    val sha256 = api.downloadApk(updateInfo, part.toFile(), onProgress)
                    ensureActive()
                    Files.move(part, stagedApk, ATOMIC_MOVE)
                    verifyPackage(stagedApk.toFile())
                    ensureActive()

                    Files.createDirectories(directory.toPath())
                    val files = directory.listFiles() ?: throw AppUpdateException("无法读取更新缓存目录。")
                    for (file in files) {
                        if (file != apk && file.isFile && file.extension in cacheExtensions && !file.delete()) {
                            throw AppUpdateException("无法清理旧的 APK 更新缓存。")
                        }
                    }
                    ensureActive()
                    Files.move(stagedApk, apk.toPath(), ATOMIC_MOVE)
                    VerifiedApk(apk, sha256)
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun verifyPackage(file: File) {
        val manager = context.packageManager
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }
        val archive = manager.getPackageArchiveInfo(file.absolutePath, flags)
            ?: throw AppUpdateException("无法读取 APK 包信息或签名。")
        if (archive.packageName != context.packageName) {
            throw AppUpdateException("APK 的包名与当前应用不一致。")
        }
        val installed = try {
            manager.getPackageInfo(context.packageName, flags)
        } catch (_: PackageManager.NameNotFoundException) {
            throw AppUpdateException("无法读取当前应用的签名。")
        }
        requireCompatibleApkVersion(
            PackageInfoCompat.getLongVersionCode(installed),
            PackageInfoCompat.getLongVersionCode(archive),
        )
        val signingMatches = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            hasTrustedApkSigning(installed.apkSigning(), archive.apkSigning(includeHistory = true))
        } else {
            hasSameApkSigners(installed.signatures.signerDigests(), archive.signatures.signerDigests())
        }
        if (!signingMatches) {
            throw AppUpdateException("APK 的签名证书与当前应用不匹配。")
        }
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private fun PackageInfo.apkSigning(includeHistory: Boolean = false): ApkSigning {
        val info = signingInfo ?: throw AppUpdateException("无法读取 APK 或当前应用的签名证书。")
        val multiple = info.hasMultipleSigners()
        val history = if (includeHistory && !multiple && info.hasPastSigningCertificates()) {
            info.signingCertificateHistory.signerDigests()
        } else {
            emptySet()
        }
        return ApkSigning(info.apkContentsSigners.signerDigests(), multiple, history)
    }

    private fun Array<Signature>?.signerDigests(): Set<String> {
        val sha256 = MessageDigest.getInstance("SHA-256")
        return orEmpty().mapTo(mutableSetOf()) { sha256.digest(it.toByteArray()).toHex() }
    }

    private companion object {
        val downloadMutex = Mutex()
        val cacheExtensions = setOf("apk", "part")
    }
}

internal sealed interface InstallResult {
    data object InstallerOpened : InstallResult
    data object PermissionRequired : InstallResult
    data class Failed(val message: String) : InstallResult
}

internal fun canInstallApk(context: Context): Boolean = updateOperation("无法读取系统安装权限。") {
    context.packageManager.canRequestPackageInstalls()
}

internal fun installApk(context: Context, apkFile: File): InstallResult =
    updateOperation("无法打开系统 APK 安装器。") {
        if (!canInstallApk(context)) return@updateOperation InstallResult.PermissionRequired
        try {
            val uri = FileProvider.getUriForFile(context, "${context.packageName}.files", apkFile)
            val intent = Intent(Intent.ACTION_VIEW)
                .setDataAndType(uri, "application/vnd.android.package-archive")
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
            InstallResult.InstallerOpened
        } catch (error: ActivityNotFoundException) {
            throw AppUpdateException("设备上找不到可用的 APK 安装器。", error)
        } catch (error: IllegalArgumentException) {
            throw AppUpdateException("无法向系统安装器共享 APK。", error)
        } catch (error: SecurityException) {
            throw AppUpdateException("系统阻止了 APK 安装，请检查安装权限。", error)
        }
    }

internal fun openUnknownAppSources(context: Context) = updateOperation("无法打开系统安装授权设置。") {
    context.startActivity(
        Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${context.packageName}"))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
    )
}

internal fun openUpdatePortal(context: Context) = updateOperation("无法打开更新门户，请检查设备浏览器。") {
    context.startActivity(
        Intent(Intent.ACTION_VIEW, Uri.parse("https://updates.neo7.cn/")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
    )
}
