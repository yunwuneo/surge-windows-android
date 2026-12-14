# Surge for Windows 开发与协作规范

本文件定义 `surge-windows` 仓库（覆盖 Windows 桌面端 Rust/Tauri/React、Android 端及无 GUI Linux Server/WebUI）的项目专属规范、在线通用 Skill 加载方式与可选运维文档查询规则。无论会话由哪款模型发起，**主会话模型默认作为指挥官（Coordinator）** 负责任务统筹、子代理调度与最终验收。

---

## 1. 公开开发与协作规范（Online Skills，按需加载）

本项目遵循公开 `skills` 仓库中的通用规范。**不要将规范全文抄录进本文件**，而是在触发对应场景时通过 HTTP 客户端直接拉取原文（Linux/macOS 使用 `curl -fsSL`，Windows PowerShell 必须使用 `curl.exe -fsSL`；**禁止用网页搜索摘要代替原文**）：

- **多代理协作与模型路由规范**：`https://raw.githubusercontent.com/yunwuneo/skills/refs/heads/main/dev/sub-agents/SKILLS.md`
  - **触发时机**：主会话在首次派发子代理或规划多代理协作前，拉取一次原文并按其中的角色路由、能力探测与验收规范执行；若子代理运行在无网络沙箱中，由主会话在任务书中传递所需规则片段。
- **README 撰写与截图验收规范**：`https://raw.githubusercontent.com/yunwuneo/skills/refs/heads/main/dev/readme/SKILLS.md`
  - **触发时机**：仅在编写、重构或审查 `README.md` 及截图时拉取原文。

### 1.1 优先级与容错

- 本文件保留的**项目专属技术栈、模块边界、构建命令与安全约定**优先级高于通用 Skill。
- 若因网络原因拉取在线规范失败，应明确向用户说明，**禁止凭记忆臆造路由规则或规范细节**。

### 1.2 本项目对通用 Skill 的差异化覆盖

- **实现子代理（Implementation）范围扩展**：除通用规范中的脚手架、Rust 后端与 React/Tauri 前端外，在本项目中同时涵盖 **Android** 端及 **Linux Server/WebUI** 编码；`gemini-4-hydrogen` 支持枚举 `low | medium | high | xhigh`（仍配置为 `high`）。
- **公开文档脱敏要求**：编写或审查 `README.md` 与截图时，正文、示例和图片均不得泄露内部更新域名、私有端点、令牌、真实节点凭据或个人路径。

---

## 2. 跨服务器运维文档查询（Server Docs API，可选能力）

仅当当前环境配置了 `SERVER_DOCS_API_URL` 与 `SERVER_DOCS_API_TOKEN`（来自系统环境变量或被 `.gitignore` 忽略的本地 `.env`）时，才在开发、部署、联调或排障需要核实服务器架构、端口占用、反代域名、FRP/Tailscale 拓扑或已有服务路径时按需查询运维文档中心，**禁止猜测未核实的服务器配置**。

- **缺省静默跳过（强制）**：
  - 若环境变量与本地 `.env` 中均未同时配置 `SERVER_DOCS_API_URL` 与 `SERVER_DOCS_API_TOKEN`，**直接忽略并静默跳过本能力**，仅基于仓库本地文件工作，不要向协作者或外部用户索要凭据。
  - 仅当用户明确要求针对私有服务器执行部署/运维/发布操作且缺少凭据时，才提示用户补充配置。
- **鉴权与安全红线（强制）**：
  - **严禁**使用文件读取工具（如 `read_file` / `cat`）查看 `.env` 内容并将其输出到上下文或命令行中；
  - 应通过单条命令在进程内部静默加载 `.env` 并传递 `Authorization: Bearer` 请求头（例如使用 `curl.exe` 的临时配置 / stdin `-K -` 或脚本内存变量），**严禁**将 Token 硬编码、写入受版本控制的文件、打印到日志或回复内容中。
  - **只读原则**：该 API 仅用于 `GET` 只读查询（不含任何密钥/凭据），仅获取架构与配置基线。
- **按需检索方式（避免全量拉取，对参数做 URL 编码）**：
  - Windows PowerShell 注意使用 `curl.exe`（不要使用 PowerShell 的 `curl` 别名），且不要使用 bash 风格的行尾 `\` 续行。
  1. **定位文件列表**（可选 `prefix` 过滤，如 `servers/`、`docs/`）：

     `GET <SERVER_DOCS_API_URL>/files?prefix=servers/`
  2. **关键词检索**（查询端口、域名、服务名等，支持 `prefix` 与 `limit`）：

     `GET <SERVER_DOCS_API_URL>/search?q=<keyword>`
  3. **读取指定文档**（加 `raw=true` 直接获取 Markdown 原文）：

     `GET <SERVER_DOCS_API_URL>/file?path=docs/topology.md&raw=true`
- **常用入口索引**：
  - `README.md`：全量服务器资产总表与导航
  - `docs/topology.md`：跨主机网络与流量拓扑（Tailscale/Headscale、FRP、反代）
  - `docs/conventions.md`：目录规范、端口规划与安全约定
  - `servers/<host>/`：单机基线、服务端口清单（`services.md`）与入口路由（`ingress.md`）

---

## 3. 项目架构边界与技术栈约束

所有编码与架构设计必须遵守以下边界（完整说明见 [ARCHITECTURE.md](./ARCHITECTURE.md)）：

- `crates/surge-conf`：保持**零 OS 特定依赖**，面向 Windows、Android 和 Linux 共用。
- `crates/surge-engine`：所有平台相关能力（系统代理、TUN 等）必须隔离在 `PlatformNetworkHooks` trait 之后。
- `src-tauri` 与 `src/`：通过清晰的 Tauri IPC 命令与事件通信，不破坏现有工作区结构。
- **Linux Server**：以无 GUI 运行和浏览器管理为目标。共享业务逻辑与 UI 须隔离桌面专属 API；首版范围与验收见 [Linux Server 路线图](./docs/linux-server-roadmap.md)。涉及跨平台改动时，分别记录各端已验证的行为与未验证项。

---

## 4. 常用本地构建、验证与签名约定（Windows PowerShell）

### 4.1 日常开发与测试命令

```powershell
# Rust 核心全量单元测试
cargo test --workspace

# 前端类型检查与生产构建
pnpm build

# 启动桌面端开发模式
pnpm tauri dev

# 构建 Windows 生产安装包
pnpm tauri build

# 构建 VMware 冒烟测试包（含 Rust 单测与内嵌前端调试版）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\vmware\Build-Smoke.ps1
```

### 4.2 打包版本与产物核对

- 构建发布包前，核对以下文件中的版本号保持一致：`package.json`、`src-tauri/tauri.conf.json`、`Cargo.toml`（`[workspace.package]`）与 `android/app/build.gradle.kts`（`versionName`）。
- Windows Release 构建（`pnpm tauri build`）产物位于：
  - `target\release\bundle\nsis\Surge for Windows_<version>_x64-setup.exe`
  - `target\release\bundle\msi\Surge for Windows_<version>_x64_en-US.msi`

### 4.3 Android Release 本地构建与 APK 签名约定

- Gradle 工具链要求 **JDK 17**（`android/app/build.gradle.kts` 中 `jvmToolchain(17)`），构建脚本要求 Android SDK Platform 35、`ANDROID_NDK_HOME`（NDK r28+）、Rust 目标 `aarch64-linux-android` 与 `x86_64-linux-android`、`cargo-ndk`，以及已生成的 `android/surge-core/libs/libbox.aar`。若当前 `JAVA_HOME` 非 JDK 17，先指向本机 JDK 17（例如缓存路径 `%LOCALAPPDATA%\Temp\surge-android-toolchain\jdk-17*` 或系统已安装的 JDK 17）：
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\android\Build-Android.ps1 -Release
  ```
- 确认输出 `android\app\build\outputs\apk\release\app-release-unsigned.apk`，且所有 `arm64-v8a` / `x86_64` `.so` 通过 16 KB `PT_LOAD` 对齐检查。
- 测试 / 预发布默认签名（若提供正式发布 keystore 则改用正式签名）：使用 Android Build Tools 35.0.0 的 `zipalign` 与 `apksigner` 搭配 `%USERPROFILE%\.android\debug.keystore` 对齐、签名并校验：
  ```powershell
  $bt = Join-Path $env:ANDROID_HOME 'build-tools\35.0.0'
  $unsigned = 'android\app\build\outputs\apk\release\app-release-unsigned.apk'
  $aligned  = 'android\app\build\outputs\apk\release\app-release-aligned.apk'
  $signed   = "android\app\build\outputs\apk\release\surge-$version-android-universal.apk"
  & (Join-Path $bt 'zipalign.exe') -f -P 16 4 $unsigned $aligned
  & (Join-Path $bt 'apksigner.bat') sign --ks "$env:USERPROFILE\.android\debug.keystore" --ks-pass pass:android --key-pass pass:android --ks-key-alias androiddebugkey --out $signed $aligned
  Remove-Item -LiteralPath $aligned -Force
  & (Join-Path $bt 'apksigner.bat') verify --verbose $signed
  & (Join-Path $bt 'zipalign.exe') -c -P 16 4 $signed
  ```
