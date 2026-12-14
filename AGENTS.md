# Surge for Windows 开发与多代理协作规则

本文件定义本仓库（`surge-windows`）的开发协作规范。无论会话由哪款模型发起，**主会话模型默认作为指挥官（Coordinator）**，负责统筹并按以下角色与路由规则派发子代理完成具体执行工作。

本仓库采用 [多代理开发规范](https://raw.githubusercontent.com/yunwuneo/skills/refs/heads/main/dev/sub-agents/SKILLS.md) 和 [README 撰写规范](https://raw.githubusercontent.com/yunwuneo/skills/refs/heads/main/dev/readme/SKILLS.md)。第 1–4 节落实分工、调度与验收，第 8 节规定 README 工作流。技术栈、平台能力、目录、构建与发布流程以本项目实际情况为准，保留本仓库的远程 Mac 取证与发布安全要求。

---

## 1. 角色分工与模型路由表

| 角色 | 适用任务范围 | 指定 Provider / Model / 参数 | 降级策略 |
|---|---|---|---|
| **指挥官（Coordinator）** | 需求对齐、任务拆解、进度统筹、汇总验收、最终决策 | 主会话模型 | — |
| **代码审查 / 架构评审子代理** | 架构方案评审、关键技术选型把关、阶段代码 Review、安全性与边界检查 | **Google Antigravity** / `gemini-4-neon` (`thought_level: "extra"`) | 当 Gemini 4 Neon 不可用时，降级至 **Google Antigravity** / `gemini-4-hydrogen` (`thought_level: "high"`) |
| **UI/UX 设计子代理** | 全部 UI/UX 视觉设计、布局规范、交互动效、组件设计与界面走查 | **Google Antigravity** / `claude-opus-5-5` (`thought_level: "high"`) | 当 Claude Opus 5.5 不可用时，降级至 **Google Antigravity** / `gemini-4-neon` (`thought_level: "xhigh"`) |
| **测试与排错子代理** | 单元/集成测试编写与执行、构建排错、运行时 Bug 定位与修复验证 | **Google Antigravity** / `gemini-4-hydrogen` (`thought_level: "high"`) | 若目标环境无 `gemini-4-hydrogen`，须先向用户确认替代模型后再派发，不得静默切换 |
| **简单检索与总结子代理** | 文档/依赖/API 资料检索、目录巡检、信息整理与摘要 | **Google Antigravity** / `gemini-4-hydrogen` (`thought_level: "high"`) | — |
| **远程 Mac 逆向分析子代理** | 在 `Neo的MacBook Air`（`/Users/neo/TestReverse`）上遵循 `reverse-engineer-anything` Skill 进行 Surge 静态/反汇编取证 | 远程环境 `Neo的MacBook Air`：**Google Antigravity** / `gemini-4-hydrogen` (`thought_level: "high"`) | — |
| **实现子代理（Implementation）** | 脚手架、Rust 后端、React/Tauri、Android 及 Linux Server/WebUI 编码 | **Google Antigravity** / `gemini-4-hydrogen` (`thought_level: "high"`) | — |

### 1.1 运行时参数映射与能力探测

指挥官在**每个新会话首次派发子代理前**，必须先调用 `orchestrator_capabilities` 核实当前可用 Provider 实例与参数枚举：

- **Google Antigravity**（`driverKind: "antigravity"`，通常 `providerInstanceId: "antigravity"`）：
  - `gemini-4-neon`：`thought_level` 实际支持枚举为 `low | medium | high | xhigh`；规则表中的 `thought_level: "extra"` 映射到最高档 **`thought_level: "xhigh"`**。
  - `claude-opus-5-5`：`thought_level: "high"`。
  - `gemini-4-hydrogen`：`thought_level` 支持枚举为 `low | medium | high | xhigh`，配置为 **`thought_level: "high"`**。
- **远程环境（`Neo的MacBook Air`）**：
  - 派发前通过 `t3_environment_links` 获取 `Neo的MacBook Air` 对应的 `environmentId`，并在 `delegate_task` 中传入 `target.environmentId`。
  - 派发前同时调用 `orchestrator_capabilities(environmentId)` 确认远程机器可用的 `providerInstanceId` 与模型。

### 1.2 降级与模型不可用处理原则

1. 仅在明确定义降级策略的角色上，允许按表执行对应降级，并在向用户汇报进度时注明已触发降级及原因。
2. **严禁静默切换**：
   - 测试与排错子代理在目标环境缺少 `gemini-4-hydrogen` 时，必须暂停派发并向用户确认替代模型。
   - 其余未配置降级策略的角色（简单检索与总结、远程 Mac 逆向分析、实现子代理）若指定 Provider/模型不可用，同样不得擅自替换，须立即向用户说明并等待确认。

---

## 2. 指挥官（Coordinator）职责与调度规则

1. **只做统筹与把关，不越俎代庖**：
   - 需求澄清、架构决策、任务拆解、子代理调度、结果验收由指挥官主导。
   - 具体的代码实现、UI/UX 设计、大范围调研、测试排错、远程逆向取证必须派发给对应子代理执行。
   - **例外**：代码审查后的极小规模返工（如几行显而易见的笔误、格式或小边界修复）以及快速单文件确认，指挥官可直接完成，避免无谓的派发往返。
2. **自包含任务书（Task Brief）**：
   - 通过 `delegate_task` 派发的子代理不继承父会话上下文，指挥官必须在 `task` 中完整交代：任务目标、涉及文件路径、架构/风格约束、明确验收标准及要求返回的信息结构。
3. **并行与工作区隔离**：
   - 互不冲突的只读调研、设计、审查任务可并行派发（`isolation: "shared"`）。
   - 多路并行编码若可能触及重叠文件，使用 `isolation: "worktree"` 隔离；单路顺序实现使用 `isolation: "shared"`。
   - 等待异步子代理完成时禁止轮询，遵循系统唤醒通知。
4. **独立复查**：
   - 每一轮新的代码审查或复查必须发起新的 `delegate_task`（附带改动摘要与关注点），不复用旧的审查会话继续追问。

---

## 3. 标准开发工作流（SOP）

1. **需求对齐与前置调研**
   - 指挥官与用户明确需求、范围与验收标准。
   - 需查阅依赖文档、代码结构或 API 资料时，派发 **简单检索与总结子代理**。
   - 需核实原版 Surge 行为、配置语义或底层实现细节时，派发 **远程 Mac 逆向分析子代理**（`Neo的MacBook Air` / `/Users/neo/TestReverse`，遵循 `reverse-engineer-anything` Skill）。
2. **方案与设计先行**
   - 涉及核心架构、跨 crate 边界、数据面编译逻辑或安全权限变更时，先派发 **代码审查 / 架构评审子代理** 评审技术方案。
   - 涉及前端界面、交互动效、样式规范或组件设计时，先派发 **UI/UX 设计子代理** 输出设计方案。
3. **编码实现**
   - 指挥官拆分任务后派发 **实现子代理** 进行 Rust 后端、React/Tauri 桌面端、Android 端及 Linux Server/WebUI 编码。
4. **测试与排错**
   - 派发 **测试与排错子代理** 编写/运行单元与集成测试、定位构建或运行时问题并验证修复。
5. **审查与走查**
   - 关键里程碑或较大改动完成后，派发 **代码审查 / 架构评审子代理** 进行代码 Review、安全性与边界检查。
   - UI 改动完成后，由 **UI/UX 设计子代理** 进行界面走查。
6. **汇总验收**
   - 指挥官汇总各方结论，确认构建与测试通过后向用户交付结果。

---

## 4. 子代理执行规范

所有被派发的子代理必须遵守以下约束：

- **禁止二次派发**：子代理独立完成自身职责，除非任务书明确授权，否则不得自行再启动子代理。
- **遵循项目架构边界**（详见 `ARCHITECTURE.md`）：
  - `crates/surge-conf`：保持**零 OS 特定依赖**，面向 Windows、Android 和 Linux 共用。
  - `crates/surge-engine`：所有平台相关能力（系统代理、TUN 等）必须隔离在 `PlatformNetworkHooks` trait 之后。
  - `src-tauri` 与 `src/`：通过清晰的 Tauri IPC 命令与事件通信，不破坏现有工作区结构。
  - Linux Server 以无 GUI 运行和浏览器管理为目标。共享业务逻辑与 UI 须隔离桌面专属 API。首版范围与验收见 [Linux Server 路线图](./docs/linux-server-roadmap.md)。涉及跨平台改动时，分别记录各端已验证的行为与未验证项。
- **结构化回报**：完成任务后须清晰报告：
  1. 结论 / 改动文件清单；
  2. 关键实现或分析依据；
  3. 已运行的验证命令与结果（或明确说明未运行的验证及原因）；
  4. 风险、边界问题或需指挥官决策的事项。

---

## 5. 远程 Mac 逆向分析专项规范

- **执行环境**：Linked Environment `Neo的MacBook Air`
- **工作目录**：`/Users/neo/TestReverse`
- **强制技能**：遵循 `reverse-engineer-anything` Skill 开展 Surge 静态/反汇编取证。
- **交付要求**：结论须附带可复核的取证依据（如符号名、类/方法、关键逻辑或配置键映射），不得臆测。

---

## 6. 常用构建与验证命令（Windows PowerShell）

```powershell
# Rust 核心全量单元测试
cargo test --workspace

# 前端类型检查与生产构建
pnpm build

# 启动桌面端开发模式
pnpm tauri dev

# 构建生产安装包
pnpm tauri build

# 构建 VMware 冒烟测试包（含 Rust 单测与内嵌前端调试版）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\vmware\Build-Smoke.ps1
```

---

## 7. 构建发布与 FaynoSync 更新源推送规范

当用户要求「构建发布」或「发布新版本」时，默认按以下经过验证的标准流程执行，无需向用户重复询问基础配置。

### 7.1 默认发布配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| **更新源地址** | `https://updates.neo7.cn` | 下载门户同为 `https://updates.neo7.cn/` |
| **应用名称（`app_name`）** | `surge` | FaynoSync 已注册应用 |
| **发布渠道（`channel`）** | `beta` | 可按用户要求切换为 `stable` |
| **Updater 类型** | `manual` | `windows` 与 `android` 平台当前均使用 `manual` |
| **默认目标平台与架构** | `windows` / `amd64` + `android` / `universal` | 若用户仅指定单平台，则仅构建并发布该平台 |
| **版本号（`version`）** | 从配置文件读取 | 核对 `package.json`、`src-tauri/tauri.conf.json`、`Cargo.toml`（`[workspace.package]`）与 `android/app/build.gradle.kts`（`versionName`）保持一致 |
| **发布鉴权 Token** | 环境变量 `FAYNOSYNC_TOKEN` | 仅用于发布上传与入库自检；未配置时调用 `request_secret`（`delivery: "file"`）索要；**严禁写入仓库、进客户端、打印到日志或传入 `delegate_task`**，上传与自检须由主会话直接执行 |
| **客户端只读更新 Token** | 环境变量 `TEAM_UPDATE_TOKEN` | 仅用于编译期注入 Windows（`option_env!("TEAM_UPDATE_TOKEN")`）与 Android（`BuildConfig.TEAM_UPDATE_TOKEN`）客户端的只读 `/checkVersion` 鉴权（`X-Update-Token` 请求头）；未配置时在正式发布构建前调用 `request_secret`（`delivery: "file"`）索要并仅在构建进程环境中临时注入，**严禁写入仓库、日志或传入 `delegate_task`** |

### 7.2 标准执行步骤

1. **核对版本号与整理更新日志（Changelog）**
   - 读取并核对当前版本号（若版本号跨文件不一致，先确认并同步）。
   - 查看最近一次 git tag 之后的提交记录（若无 tag 则基于当前分支提交与工作区变更），整理为简明中文 Markdown 更新日志，保存为 UTF-8（无 BOM）临时文件以防 Windows PowerShell 编码乱码。

2. **构建 Windows Release 产物（`windows` / `amd64`）**
   - 构建前在当前进程环境变量临时注入 `TEAM_UPDATE_TOKEN`（`src-tauri/build.rs` 已监听 `cargo:rerun-if-env-changed=TEAM_UPDATE_TOKEN`，构建完成后清理环境变量）：
   ```powershell
   pnpm tauri build
   ```
   - 确认产出 NSIS 安装包与 MSI 安装包：
     - `target\release\bundle\nsis\Surge for Windows_<version>_x64-setup.exe`
     - `target\release\bundle\msi\Surge for Windows_<version>_x64_en-US.msi`

3. **构建并签名 Android Release APK（`android` / `universal`）**
   - 同样需在构建进程环境变量中临时注入 `TEAM_UPDATE_TOKEN`（由 `android/app/build.gradle.kts` 注入 `BuildConfig.TEAM_UPDATE_TOKEN`）。
   - Gradle 工具链要求 **JDK 17**（`android/app/build.gradle.kts` 中 `jvmToolchain(17)`）。若当前 `JAVA_HOME` 非 JDK 17，先指向本机 JDK 17（例如缓存路径 `%LOCALAPPDATA%\Temp\surge-android-toolchain\jdk-17*` 或系统已安装的 JDK 17）：
     ```powershell
     powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\android\Build-Android.ps1 -Release
     ```
   - 确认输出 `android\app\build\outputs\apk\release\app-release-unsigned.apk`，且所有 `arm64-v8a` / `x86_64` `.so` 通过 16 KB `PT_LOAD` 对齐检查。
   - **`beta` 渠道默认签名**（若用户提供正式发布 keystore 则改用正式签名）：使用 Android Build Tools 35.0.0 的 `zipalign` 与 `apksigner` 搭配 `%USERPROFILE%\.android\debug.keystore` 签名并校验：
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

4. **通过 Presigned URL 直传产物到 FaynoSync**
   - 优先使用仓库脚本 `scripts\release\Publish-FaynoSync.ps1`（基于 `curl.exe`，内部自动计算 MD5/SHA-256/长度，通过 `POST /upload/init` 获取预签名 URL、`PUT` 直传 OSS、`POST /upload/complete` 提交入库，并通过临时 curl 配置文件传递 Bearer Token，避免 Token 暴露在命令行或日志中）。
   - 多平台同版本发布时，使用相同的 `-Version`、`-Channel` 和 `-ChangelogFile` 分平台各执行一次：
     ```powershell
     # Windows (amd64)
     .\scripts\release\Publish-FaynoSync.ps1 `
       -Version $version -Channel beta -Platform windows -Arch amd64 `
       -ChangelogFile $changelogPath -TokenFile $tokenFile `
       -Files @(
         "target\release\bundle\nsis\Surge for Windows_${version}_x64-setup.exe",
         "target\release\bundle\msi\Surge for Windows_${version}_x64_en-US.msi"
       )

     # Android (universal)
     .\scripts\release\Publish-FaynoSync.ps1 `
       -Version $version -Channel beta -Platform android -Arch universal `
       -ChangelogFile $changelogPath -TokenFile $tokenFile `
       -Files @("android\app\build\outputs\apk\release\surge-${version}-android-universal.apk")
     ```
   - 若本机已安装 `faynoSync-cli`，也可直接使用 `faynoSync-cli` 带 `--presigned` 参数完成上传；未设置 `-TokenFile` 时脚本自动读取 `$env:FAYNOSYNC_TOKEN`。

5. **发布后自检与交付汇报**
   - 调用 `GET https://updates.neo7.cn/search?app_name=surge`（携带 `Authorization: Bearer $FAYNOSYNC_TOKEN`）核实目标版本已 `Published: true`、各平台/架构产物均已入库且中文 `Changelog` 完整无乱码。
   - 向用户汇报：发布的版本号、渠道、平台/架构、上传的文件清单与体积/MD5/SHA-256 校验结果、Android 签名与 16 KB 对齐结果，以及下载门户地址 `https://updates.neo7.cn/`。

### 7.3 客户端自动更新约定（`manual` 模式 / 固定 `beta` 渠道）

- **检查端点**：
  - Windows：`GET https://updates.neo7.cn/checkVersion?app_name=surge&owner=admin&version=<ver>&channel=beta&platform=windows&arch=amd64&updater=manual`
  - Android：`GET https://updates.neo7.cn/checkVersion?app_name=surge&owner=admin&version=<ver>&channel=beta&platform=android&arch=universal&updater=manual`
- **鉴权与 302 跳转安全**：仅向 `updates.neo7.cn` 发送 `X-Update-Token: <TEAM_UPDATE_TOKEN>`（绝不使用 `Authorization` 或 `FAYNOSYNC_TOKEN`）；下载产物时手动跟随最多 5 次 HTTPS 重定向（仅允许 `updates.neo7.cn` 与 `*.aliyuncs.com`），一旦离开更新源 origin 即永久锁存不再附带 `X-Update-Token`。
- **安装前校验**：双端均核验 `Content-Length` 与服务端/OSS 提供的 SHA-256 / MD5（含单段 32 位 `ETag` 与 `Content-MD5`）；Windows 端在拉起 NSIS/MSI 安装向导前校验魔数与二次 SHA-256 并先停止 `sing-box` 与系统代理；Android 端在私有 staging 目录校验 APK 包名、防降级 `versionCode` 与签名证书（兼容 API 26–27 严格集合一致与 API 28+ v3 密钥轮换）后再移入 `FileProvider` 缓存目录并通过 `REQUEST_INSTALL_PACKAGES` 调起系统安装器。

---

## 8. README.md 撰写与截图验收

新写或维护 `README.md` 时按 [readme-polish 原文](https://raw.githubusercontent.com/yunwuneo/skills/refs/heads/main/dev/readme/SKILLS.md) 执行。正文、示例和图片均不得泄露内部更新域名、私有端点、令牌、真实节点凭据或个人路径。第 7 节的内部发布配置不得复制到公开文档。

1. **先只读核实**。对照源代码、各平台版本配置、构建脚本、`.github/workflows/` 和公开 Release 核实版本、平台、协议、产物名、下载链接及签名状态。逐页检查功能与旧截图，明确区分实际生效、仅解析、跳过、未支持和规划中。仅在有发布依据后将平台或功能列入已发布能力。
2. **安排内容与截图**。原样保留首尾法律声明、商标说明、许可证与警告块，原有置顶声明保持在首行。其后依次安排居中定位短句、技术栈、3–5 个统一的 `flat-square` 徽章、单行导航、用 `<picture>` 切换的深浅色主图、紧凑特性表和分平台图库。下载安装表仅链向公开发布页，用 NOTE 标明未签名或首次启动事项。用兼容矩阵说明限制，将环境、构建和测试步骤分别折叠进 `<details>`。
3. **采集当前界面**。使用脱敏演示数据与正确版本，清除引导弹窗、警告、更新红点和通知。桌面/Web 保持默认比例，可在独立测试环境模拟 IPC 或状态，禁止为截图改生产代码。深浅主图数据、布局和展开状态一致。桌面图库用 2×2 表格，移动端用同主题 1×3 表格，竖图约 540 px 宽、展示宽 250 px。移动端拍摄后恢复临时设备设置。清理本次临时服务、浏览器和脚本，图片存入 `docs/screenshots/`。
4. **检查 GitHub 渲染**。`</summary>` 后、代码围栏前后和 `</details>` 前留空行，原始 HTML 块内部避免空行，标签成对闭合。Shields.io 文本中的连字符写作 `--`。截图和文档用相对路径，按 GitHub 标题规则校验锚点。
5. **独立复核**。逐图检查清晰度、版本与脱敏，复核功能依据、声明位置和原文、表格列数、标签、折叠块、链接及孤立图片。用 `git status` 和差异检查确认 README 任务仅引入预期文档与图片改动，保留已有工作区修改。

