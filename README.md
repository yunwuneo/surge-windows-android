# Surge for Windows and Android

> [!WARNING]
> **重要声明：本项目为独立开发的非官方第三方开源项目，与正版 Surge / NSSurge（iOS / macOS / tvOS）及其开发者 Yachen Liu 没有任何隶属、授权、赞助或合作关系。**
>
> **Important Notice:** This is an independent, unofficial open-source community project and is **NOT** affiliated with, endorsed by, sponsored by, or connected to the official **Surge / NSSurge** software or its developer **Yachen Liu** in any way.
>
> 请勿就本项目向正版 Surge 官方渠道寻求技术支持。完整条款请参阅文末 [免责声明与商标声明](#免责声明与商标声明--disclaimer--trademark-notice)。

一个**独立、非官方的第三方开源**客户端，面向 Windows 和 Android 平台提供 **Surge 配置语法兼容**能力（基于开源 `sing-box` 内核，与正版 Surge / NSSurge 无任何关系）。

Windows 的 Tauri v2 / React 客户端和 Android 的 Jetpack Compose 客户端共用 Rust 控制面及开源 `sing-box` 数据面。

- **原生 `.conf` 与 `.sgmodule` 解析引擎**：支持 `[General]`、`[Proxy]`、`[Proxy Group]`、`[Rule]`、`[Host]`、`[URL Rewrite]`、`[MITM]`、`[Script]` 解析，支持模块 `#!arguments` 参数替换与 `%APPEND%` / `%INSERT%` 合并。
- **稳定开源内核驱动 (`sing-box 1.12+`)**：自动将 Surge 配置编译为最新 `sing-box 1.12+` 标准配置，覆盖 `ss`、`trojan`、`vmess`、`hysteria2`、`tuic`、`wireguard`、`http/socks5` 等公开协议，内置应用内一键下载官方 `sing-box` 内核。
- **Surge 风格实时请求面板 (Recent Requests)**：实时捕获活跃与历史连接、Windows 进程名与完整路径、上下行流量，并关联 **Surge `.conf` 精确规则行号追踪**。
- **交互式规则测试器 (Rule Tester)**：输入任意域名、IP、URL 或进程名，毫秒级模拟并展示精确命中的 `.conf` 规则行与策略链路。
- **系统代理与增强模式 (TUN)**：原生管理 Windows 注册表/WinInet 系统代理热切换，支持管理员权限下开启 `WinTun` 透明接管与系统托盘快捷控制。
- **HTTPS MITM 与外部资源**支持证书管理、重写、Map Local、QuickJS 脚本、远程规则集与策略订阅缓存。
- **Android VPN** 通过 UniFFI 和进程内 libbox 接入共享引擎，支持 API 26–35、`PACKAGE-NAME` 规则、通知栏与快捷设置磁贴。

> 详细跨平台与分阶段架构设计请参阅 [ARCHITECTURE.md](./ARCHITECTURE.md)。

## Android 构建

在 Windows 上准备 JDK 17、Go 1.24、Android SDK 35、NDK r28 和 Rust Android 目标。构建脚本、证书安装和实机验收步骤见 [Android README](./android/README.md)。

## Windows 快速开始

### 环境依赖
- **Rust** `1.85+` (`stable-x86_64-pc-windows-msvc` + Visual Studio C++ Build Tools)
- **Node.js** `20+` & **pnpm**

### 开发与运行

```powershell
# 1. 安装前端依赖
pnpm install

# 2. 运行 Rust 核心全量单元测试（配置解析、规则追踪、sing-box 编译器）
cargo test --workspace

# 3. 启动桌面端开发模式
pnpm tauri dev

# 4. 构建生产安装包
pnpm tauri build
```

### VMware Workstation 冒烟测试

在宿主机的项目目录运行以下命令。脚本运行 Rust 单元测试，并把内嵌前端的 Tauri 调试版、sing-box 和测试入口放进 `target\vmware-smoke`。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\vmware\Build-Smoke.ps1
```

1. 在 VMware 中为 Windows 11 x64 客机保留 NAT，确认 VMware Tools 和 WebView2 Runtime 已安装。
2. 在 **VM Settings → Options → Shared Folders** 添加只读共享 `SurgeSmoke`，宿主机路径选 `target\vmware-smoke`。也可以直接把整个目录复制到客机。
3. 在客机打开 `\\vmware-host\Shared Folders\SurgeSmoke` 并双击 `Run-Smoke.cmd`。脚本用当前权限验证桌面端和 Tauri IPC，再通过一次 UAC 启动网络引擎测试，检查规则追踪、HTTP/SOCKS5、Clash 遥测、WinInet 系统代理以及 WinTun 路由和 HTTPS。结束时会停止内核并恢复原来的代理设置。

默认探测 `https://example.com/`。客机需要能通过 NAT 访问该站点。也可在客机执行 `Run-Smoke.cmd -ProbeUrl https://example.org/` 来使用其他可达的 HTTPS 地址。结果和客户端日志位于客机 `%LOCALAPPDATA%\SurgeVmwareSmoke`。测试版使用独立的应用数据目录，客机无需安装 Node.js、Rust 或 Vite。

从宿主机自动执行时，可以用 VMware Tools 的 Guest Operations 分别调用 `Invoke-Smoke.ps1`。在客机已登录的桌面会话里传入 `-LaunchOnly`，验证 WebView 和 Tauri IPC。网络引擎测试需要在已经拥有管理员权限的客机后台会话里执行同一脚本，省略 `-LaunchOnly`，这一阶段无需手动确认 UAC。两个阶段分别写入 `launch.log` 和 `smoke.log`。

### 关于底层 `sing-box` 内核
启动客户端后：
1. 如果本机 `PATH` 或应用数据目录尚未安装 `sing-box.exe`，可在 **概览 (Overview)** 页直接点击 **「一键下载官方 sing-box 内核」**，或手动将 `sing-box.exe` 放入应用数据目录 `runtime-data/bin/`。
2. 即使尚未启动底层内核，依然可以离线编辑导入 `.conf` / `.sgmodule`、使用 **规则测试器**、查看编译后的 `sing-box` 配置，或开启 **演示流量流** 预览请求追踪体验。

## 免责声明与商标声明 / Disclaimer & Trademark Notice

### 中文声明

1. **非官方独立项目**：本项目（Surge for Windows & Android）是由社区独立开发与维护的第三方开源项目，与正版 **Surge / NSSurge**（iOS / macOS / tvOS）及其开发者 **Yachen Liu** 没有任何隶属、授权、赞助、代理或合作关系。
2. **不含原版代码与私有协议**：本项目**不包含**任何原版 Surge 的闭源源代码、二进制文件或私有协议实现。底层代理数据面完全基于开源 `sing-box` 内核驱动。
3. **仅兼容公开配置语法**：本项目仅实现对 Surge 公开 `.conf` 配置文件与 `.sgmodule` 模块语法的解析与兼容支持，部分原版专属特性、规则细节或运行行为可能存在差异。
4. **商标归属**：`Surge`、`NSSurge` 及其他第三方产品名称与标识的商标权利均归各自权利人所有。本项目提及上述名称仅用于说明配置语法兼容性（指示性引用）。
5. **技术支持渠道**：如在使用过程中遇到安装、配置、故障或功能问题，请仅通过本项目的开源代码仓库 Issues 或发布渠道反馈，**请勿**向正版 Surge 官方渠道（官网、社区论坛、邮件、社交媒体等）寻求支持或提交问题。
6. **开源许可与无担保声明**：本项目以 **MIT 许可证**按“现状”（"AS IS"）提供，不附带任何明示或暗示的担保（包括但不限于适销性、特定用途适用性及不侵权担保）。在任何情况下，作者或贡献者均不对因使用本项目引起的任何直接或间接损失承担责任。请使用者自行核验所导入配置的安全性，并严格遵守当地法律法规。

### English Disclaimer

1. **Unofficial & Independent Project**: This project (*Surge for Windows & Android*) is an independent, community-maintained open-source client. It has **no affiliation, association, authorization, sponsorship, endorsement, or partnership** with the official **Surge / NSSurge** (iOS / macOS / tvOS) or its developer **Yachen Liu**.
2. **No Proprietary Code or Protocols**: This project does **not** contain any closed-source code, binaries, or proprietary protocols from the official Surge software. Its underlying proxy data plane is powered by the open-source `sing-box` core.
3. **Configuration Compatibility Only**: Compatibility is limited to parsing and translating publicly documented Surge `.conf` profiles and `.sgmodule` syntax. Behavior and feature coverage may differ from the official Surge client.
4. **Trademarks**: `Surge`, `NSSurge`, and all other third-party product names or logos are trademarks or registered trademarks of their respective owners. Their mention in this project is solely for nominative reference to describe configuration compatibility.
5. **No Official Support**: Please do **NOT** contact the official Surge / NSSurge support channels (website, forums, email, social media, etc.) regarding any bug reports, questions, or issues related to this project. Report issues exclusively through this repository.
6. **License & Warranty**: This software is provided **"AS IS"** under the **MIT License**, without warranty of any kind, express or implied. In no event shall the authors or contributors be liable for any direct or indirect damages arising from the use of this software. Users are solely responsible for verifying the trustworthiness of imported configurations and complying with applicable local laws and regulations.
