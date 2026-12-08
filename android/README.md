# Surge for Android

> [!WARNING]
> **非官方开源声明**：本 Android 客户端为独立第三方开源社区项目，基于 `sing-box (libbox)` 内核，仅兼容 Surge 配置语法，**与正版 Surge / NSSurge 及其开发者 Yachen Liu 无任何关系**。请勿向正版 Surge 官方渠道寻求支持。
>
> *Unofficial open-source project powered by `sing-box (libbox)`. Not affiliated with or endorsed by official Surge / NSSurge or Yachen Liu.*
>
> 完整条款请阅读根目录 [免责声明与商标声明](../README.md#免责声明与商标声明--disclaimer--trademark-notice)。

Android 客户端使用 Jetpack Compose 和 Material 3，支持 Android 8.0 至 15（API 26–35）。它与 Windows 客户端共用 Rust 配置引擎、规则追踪、外部资源、请求检查与 MITM 逻辑。首次启动读取仓库的 [默认配置](../profiles/default.conf)。

- `:app` 提供五个主界面、证书安装向导和系统快捷设置磁贴。
- `:surge-core` 通过 UniFFI/JNA 连接 Rust，管理 Android `VpnService` 和进程内的 sing-box `libbox`。

## Windows 构建

准备 JDK 17、Go 1.24、Git、Rust stable、Android SDK Platform 35、Build Tools 35 和 NDK r28 或更新版本。将 `JAVA_HOME`、`ANDROID_HOME` 设置为对应目录。装有多个 NDK 时可给构建脚本传入 `-NdkPath`。默认启用 QuickJS，Windows 需要可由 bindgen 加载的 `libclang.dll`，可通过 `LIBCLANG_PATH` 指向其目录。

```powershell
rustup target add aarch64-linux-android x86_64-linux-android
cargo install --locked cargo-ndk

powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\android\Build-Libbox.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\android\Generate-Bindings.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\android\Build-Android.ps1
```

`Build-Libbox.ps1` 以 `v1.12.12` 为默认标签，使用该版本锁定的 SagerNet gomobile 构建 `surge-core/libs/libbox.aar`。Android 端持有 `VpnService.Builder.establish()` 返回的描述符，libbox 使用它的副本。停止 libbox 后由 Android 端关闭原描述符。切换其他 1.12.x 标签后应重新验证 Java 接口和 VPN 生命周期。

`Build-Android.ps1` 将 arm64-v8a 和 x86_64 的 Rust 库输出到 `surge-core/src/main/jniLibs`，重新生成绑定，并通过 Gradle Wrapper 生成 APK。也可单独运行 `Generate-Bindings.ps1` 来检查或更新 Kotlin 契约。APK 位于 `app/build/outputs/apk/`。使用 `-Release` 构建启用 R8 的未签名 Release 包，使用 `-NoQuickJs` 禁用 JavaScript 执行，并保留其他 HTTPS 处理功能。

APK 会保留 UniFFI、JNA、gomobile 和 libbox 的 JNI 入口。Rust 和 libbox 使用 16 KB 链接对齐，AGP 8.7 负责 APK 内未压缩库的 ZIP 对齐。锁定的 JNA 5.15.0 AAR 中，arm64-v8a 的 dispatcher 支持 16 KB，x86_64 的 dispatcher 为 4 KB。x86_64 用于 4 KB 模拟器。可使用 NDK 的 `llvm-readelf -l` 验证 ELF 的 `LOAD` 对齐，并使用 Build Tools 的 `zipalign -c -P 16 -v 4 <apk>` 检查 APK。发布前在 arm64 16 KB 设备上验证实际启动。

## 安装和信任 CA

1. 在「配置 → MITM 与脚本」生成证书，将 `Surge-Root-CA.crt` 导出到下载目录，或把 `.pem` 分享到文件应用。Android 8–9 会使用 Surge 的外部下载目录，页面会显示完整路径。
2. 打开系统安全设置，在凭据或加密与凭据中选择安装 CA 证书。安装需要系统确认，菜单名称可能随设备厂商变化。
3. 返回证书页，选择「重新检测」，比对 SHA-256 指纹并确认状态为「系统已信任」。只对配置指定的主机启用 MITM。部分应用仅信任系统内置 CA 或使用证书固定，需用接受用户 CA 的测试应用验收。

## 实机验收

- API 26–28 验证 VPN 授权、IPv4/IPv6 和旧版路由。API 29–32 验证应用 UID 归属和 HTTP 代理。API 33–35 验证路由排除、通知权限被拒后的启动和前台服务。
- 使用 Wi-Fi 和移动网络验证默认接口切换。反复启停 VPN 并从系统撤销授权，检查设备恢复联网、前台通知消失、长时间运行时文件描述符数量稳定。
- 用白名单和排除名单配置验证分应用路由与自包绕过。若另一个 VPN 始终开启，检查冲突提示和系统设置入口。
- 用快捷设置磁贴和通知按钮启停 VPN、循环三种模式，并确认息屏后通知改为静态文案。
- 导入带 `PACKAGE-NAME` 的配置与带 `#!arguments` 的模块。验证策略测速、订阅更新、规则测试和请求定位。验证敏感 HTTP 标头 15 秒后隐藏，切换标签、关闭详情或应用进入后台时立即隐藏。
- 在受控测试站点验证 CA 信任、MITM、重写与脚本日志。分别验证 Debug APK 和签名后的 R8 Release APK。
