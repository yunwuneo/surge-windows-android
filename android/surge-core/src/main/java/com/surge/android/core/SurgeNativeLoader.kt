package com.surge.android.core

object SurgeNativeLoader {
    val error: String? by lazy {
        try {
            System.loadLibrary("surge_uniffi")
            null
        } catch (error: LinkageError) {
            "无法加载 Surge 原生库（${error.javaClass.simpleName}）。请检查 APK 是否包含设备 ABI 对应的原生库。"
        } catch (error: SecurityException) {
            "Android 拒绝加载 Surge 原生库。"
        }
    }
}
