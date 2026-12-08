package com.surge.android.update

internal data class ApkSigning(
    val current: Set<String>,
    val multiple: Boolean,
    val history: Set<String> = emptySet(),
)

internal fun hasSameApkSigners(installed: Set<String>, archive: Set<String>): Boolean =
    installed.isNotEmpty() && archive == installed

internal fun hasTrustedApkSigning(installed: ApkSigning, archive: ApkSigning): Boolean {
    if (installed.multiple || archive.multiple) {
        return installed.multiple && archive.multiple && hasSameApkSigners(installed.current, archive.current)
    }
    return installed.current.size == 1 && archive.current.size == 1 &&
        (archive.current == installed.current || installed.current.single() in archive.history)
}

internal fun requireCompatibleApkVersion(installedVersionCode: Long, archiveVersionCode: Long) {
    if (archiveVersionCode < installedVersionCode) {
        throw AppUpdateException("APK 的版本低于当前安装版本，无法降级安装。")
    }
}
