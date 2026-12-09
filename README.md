# Surge for Windows and Android

> [!WARNING]
> **重要声明：本项目为独立开发的非官方第三方开源项目，与正版 Surge / NSSurge（iOS / macOS / tvOS）及其开发者 Yachen Liu 没有任何隶属、授权、赞助或合作关系。**
>
> **Important Notice:** This is an independent, unofficial open-source community project and is **NOT** affiliated with, endorsed by, sponsored by, or connected to the official **Surge / NSSurge** software or its developer **Yachen Liu** in any way.
>
> 请勿就本项目向正版 Surge 官方渠道寻求技术支持。完整条款请参阅文末 [免责声明与商标声明](#免责声明与商标声明--disclaimer--trademark-notice)。

<div align="center">
  <p>
    <strong>兼容 Surge 公开配置语法的非官方 Windows 与 Android 开源客户端</strong><br>
    Rust · sing-box · Tauri v2 / React · Jetpack Compose
  </p>
  <p>
    <a href="https://github.com/yunwuneo/surge-windows-android/releases"><img src="https://img.shields.io/badge/release-v0.1.1-2F81F7?style=flat-square" alt="release v0.1.1"></a>
    <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Android-57606A?style=flat-square" alt="platform Windows | Android">
    <img src="https://img.shields.io/badge/core-sing--box%201.12%2B-57606A?style=flat-square" alt="core sing-box 1.12+">
    <img src="https://img.shields.io/badge/android-API%2026--35-57606A?style=flat-square" alt="android API 26-35">
    <img src="https://img.shields.io/badge/license-MIT-57606A?style=flat-square" alt="license MIT">
  </p>
  <p>
    <a href="#核心特性">核心特性</a> ·
    <a href="#界面预览">界面预览</a> ·
    <a href="#下载与快速开始">下载安装</a> ·
    <a href="#协议与配置语法兼容">兼容矩阵</a> ·
    <a href="#双端能力对比">双端对比</a> ·
    <a href="#开发与构建">开发构建</a> ·
    <a href="#免责声明与商标声明--disclaimer--trademark-notice">免责声明</a>
  </p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/screenshots/win-overview-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="./docs/screenshots/win-overview-light.png">
    <img src="./docs/screenshots/win-overview-light.png" alt="Surge v0.1.1 Windows 概览页，显示接管方式、出站模式与流量趋势" width="100%">
  </picture>
  <p><sub>Windows v0.1.1 概览 · 实时吞吐、连接统计与接管状态</sub></p>
</div>

## 核心特性

<table>
  <tr>
    <td width="50%" valign="top"><strong>共享 Rust 引擎</strong><br>双端共用配置解析、规则追踪与遥测，将 Surge 配置编译为 <code>sing-box 1.12+</code> 配置。</td>
    <td width="50%" valign="top"><strong>原生语法与模块合并</strong><br>导入 <code>.conf</code> 与 <code>.sgmodule</code>，支持 <code>#!arguments</code> 替换、<code>%APPEND%</code> / <code>%INSERT%</code> 合并及远程规则集和策略订阅缓存。</td>
  </tr>
  <tr>
    <td width="50%" valign="top"><strong>实时抓包与精确溯源</strong><br>查看活跃与历史连接、上下行流量、命中规则的原始行号和模块来源。</td>
    <td width="50%" valign="top"><strong>交互式规则测试器</strong><br>输入域名、IP、URL、Windows 进程名或 Android 包名，查看命中行、策略链路与耗时。</td>
  </tr>
  <tr>
    <td width="50%" valign="top"><strong>HTTPS MITM 与 QuickJS</strong><br>管理根证书，按主机名执行 URL / 标头重写、内联 Map Local 和 HTTP 请求／响应脚本。</td>
    <td width="50%" valign="top"><strong>原生系统集成</strong><br>Windows 提供 WinInet 系统代理、WinTun 增强模式和托盘控制。Android 使用 VPN、前台通知和快捷设置磁贴。</td>
  </tr>
</table>

## 界面预览

### Windows 桌面端

<table>
  <tr>
    <td width="50%" valign="top" align="center">
      <img src="./docs/screenshots/win-requests-dark.png" alt="Windows 实时请求流与 HTTP 抓包详情" width="100%"><br>
      <strong>实时请求与抓包</strong><br>
      <sub>状态筛选、<code>MITM</code> / <code>Rewrite</code> / <code>Script</code> 标记，四栏详情中的 HTTP Body 预览与 HAR 导出</sub>
    </td>
    <td width="50%" valign="top" align="center">
      <img src="./docs/screenshots/win-policies-dark.png" alt="Windows 策略组、订阅与延迟测速" width="100%"><br>
      <strong>策略组与延迟测速</strong><br>
      <sub>策略热切换、<code>url-test</code> 自动优选、远程 <code>policy-path</code> 刷新与多协议节点延迟排行</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top" align="center">
      <img src="./docs/screenshots/win-rules-dark.png" alt="Windows 规则测试器与模块来源" width="100%"><br>
      <strong>规则测试与溯源</strong><br>
      <sub>精确 <code>.conf</code> 行号、策略链路、微秒耗时与 <code>.sgmodule</code> 来源标签</sub>
    </td>
    <td width="50%" valign="top" align="center">
      <img src="./docs/screenshots/win-mitm-dark.png" alt="Windows HTTPS MITM 信任向导与重写和脚本状态" width="100%"><br>
      <strong>HTTPS MITM 与脚本</strong><br>
      <sub>三步信任向导、ECDSA P-256 根 CA、主机名包含／排除与重写和脚本计数</sub>
    </td>
  </tr>
</table>

### Android 移动端

<table>
  <tr>
    <td width="33.3%" align="center" valign="top">
      <img src="./docs/screenshots/android-overview.png" alt="Android 概览页与 60 秒吞吐面积图" width="250"><br>
      <strong>概览</strong><br>
      <sub>模式切换、实时速率、60 秒吞吐面积图与流量统计</sub>
    </td>
    <td width="33.3%" align="center" valign="top">
      <img src="./docs/screenshots/android-requests.png" alt="Android 实时请求流与策略标签" width="250"><br>
      <strong>请求流</strong><br>
      <sub>状态筛选、实时连接列表与策略标签</sub>
    </td>
    <td width="33.3%" align="center" valign="top">
      <img src="./docs/screenshots/android-rules.png" alt="Android 包名规则测试器与命中链路" width="250"><br>
      <strong>规则测试</strong><br>
      <sub><code>PACKAGE-NAME</code> 测试、精确行号与策略链路</sub>
    </td>
  </tr>
</table>

## 下载与快速开始

在 [GitHub Releases](https://github.com/yunwuneo/surge-windows-android/releases) 的 **v0.1.1** 发布条目中选择安装包。

| 平台 | 安装包 | 说明 |
| --- | --- | --- |
| Windows x64 | `surge-0.1.1-windows-x64-setup.exe`<br>`surge-0.1.1-windows-x64.msi` | NSIS 安装程序（EXE）或 MSI 安装包 |
| Android 8.0–15 | `surge-0.1.1-android-universal.apk` | 通用签名 APK，包含 `arm64-v8a` 与 `x86_64`，APK ZIP 采用 16 KB 对齐 |

> [!NOTE]
> Windows 安装包为未签名的开源构建。若触发 SmartScreen，核验安装包来源后可选择「更多信息 → 仍要运行」。
>
> Windows 首次启动时，可在「概览」选择「下载 sing-box」，或直接离线导入配置、测试规则和试用演示流量。Android APK 已内置 libbox，在「概览」启动 VPN 并完成系统授权即可。

## 协议与配置语法兼容

| 类别 | v0.1.1 支持范围 |
| --- | --- |
| 出站协议 | 可编译 `ss`、`trojan`、`vmess`、`vless`、`hysteria2`、`tuic`、`anytls`、`http` / `https`、`socks5` / `socks5-tls`，内置 `DIRECT` / `REJECT`。`wireguard` 仅解析，编译出站时自动跳过并告警。 |
| 策略组 | `select` 映射为 `selector`。`url-test`、`fallback` 和 `smart` 映射为 `urltest`。`load-balance` 和 `subnet` 解析后降级为 `selector`。支持 `policy-path`、`policy-regex-filter`、`include-other-group`、`include-all-proxies`。 |
| 配置段落 | 解析 `[General]`、`[Proxy]`、`[Proxy Group]`、`[Rule]`、`[Host]`、`[URL Rewrite]`、`[Header Rewrite]`、`[Map Local]`、`[MITM]`、`[Script]`。 |
| 规则类型 | `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`SRC-IP`、`DEST-PORT`、`PROTOCOL`、`PROCESS-NAME`、`PROCESS-PATH`、`RULE-SET`、`DOMAIN-SET`、`AND`、`OR`、`NOT`、`FINAL`。Android 另支持精确包名 `PACKAGE-NAME`。`GEOIP` 当前仅编译 `GEOIP,CN`，依赖 `geoip-cn.srs`。 |
| MITM 与重写 | HTTPS MITM 按主机名包含／排除规则生效，支持 URL 重写及请求／响应头重写。Map Local 支持内联 `text`、`base64`、`tiny-gif`，出于安全策略跳过本地 `file` 读取。 |
| QuickJS 脚本 | 执行 `type=http-request`、`type=http-response`。`cron`、`event`、`dns`、`rule`、`generic` 当前仅解析，暂不调度。 |

VLESS 支持 TLS、REALITY、Vision、WebSocket、HTTPUpgrade、gRPC 和 XUDP。REALITY 和 TLS 指纹需要启用 `with_utls` 的内核。多值 `alpn` 需用引号包裹，例如 `alpn="h2,http/1.1"`。`xtls-rprx-vision-udp443` 会规范化为 `xtls-rprx-vision`，sing-box 的 Vision 默认允许 UDP/443。启用 `xhttp`、非 `none` 的 VLESS `encryption` 或 `reality-mldsa65-verify` 的节点会跳过。编译器也会跳过使用 `server-cert-fingerprint-sha256`、`server-cert-verify-name`、`client-cert` 或 `ech-config` 的节点，避免丢失配置指定的安全校验。

## 双端能力对比

| 能力项 | Windows 桌面端 | Android 移动端 |
| --- | --- | --- |
| 技术栈 | Tauri v2、React、TypeScript | Kotlin、Jetpack Compose、Material 3 |
| 数据面接入 | 独立 `sing-box` 进程，本地 HTTP / SOCKS5 入口 | UniFFI 接入 Rust 控制面，进程内 libbox 使用 VPN 的 TUN 文件描述符 |
| 页面结构 | 七个侧栏页面，包括独立的「解密与脚本」「配置与模块」「设置」 | 五个底部标签（概览、请求、策略、规则、配置），从配置页进入 MITM 和配置管理 |
| 流量接管 | WinInet 系统代理热切换，管理员可启用 WinTun 增强模式 | `VpnService` 全局接管（自动绕过自身），支持通过 `PACKAGE-NAME` 规则分应用分流，Android 10+ 支持 VPN 内 HTTP 代理 |
| 进程／包名归属 | 显示进程名与 EXE 完整路径，支持 `PROCESS-NAME` / `PROCESS-PATH` | Android 10+ 根据连接 UID 识别应用包名，支持精确 `PACKAGE-NAME` 规则 |
| 请求检查与隐私 | 四栏详情、HTTP Body 预览与敏感头脱敏的 HAR 导出 | 底部抽屉展示概览、HTTP、规则与原始数据，敏感 HTTP 头默认脱敏，临时查看后 15 秒自动恢复脱敏 |
| 快捷交互 | 系统托盘与 `Ctrl+K` 命令面板 | VPN 运行时的常驻通知栏与快捷设置（QS）磁贴 |

## 开发与构建

跨平台设计见 [ARCHITECTURE.md](./ARCHITECTURE.md)，Android 工具链与实机验收见 [android/README.md](./android/README.md)。

<details>
<summary>从源码构建 Windows 桌面端</summary>

- **Rust** `1.85+`（`stable-x86_64-pc-windows-msvc` + Visual Studio C++ Build Tools）
- **Node.js** `20+` 与 **pnpm**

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

</details>

<details>
<summary>从源码构建 Android 客户端</summary>

在 Windows 上准备 JDK 17、Go 1.24、Android SDK 35、NDK r28 和 Rust Android 目标（`aarch64-linux-android`、`x86_64-linux-android`）。构建脚本、证书安装和实机验收步骤见 [android/README.md](./android/README.md)。

</details>

<details>
<summary>关于底层 sing-box 内核与离线预览</summary>

1. 如果本机 `PATH` 或应用数据目录尚未安装 `sing-box.exe`，可在 **概览 (Overview)** 页选择 **「下载 sing-box」** 一键安装官方内核，或手动将 `sing-box.exe` 放入应用数据目录 `runtime-data/bin/`。
2. 即使尚未启动底层内核，依然可以离线导入和编辑 `.conf` / `.sgmodule`、使用 **规则测试器**、查看编译后的 `sing-box` 配置，或开启 **演示流量** 预览请求追踪体验。

</details>

<details>
<summary>VMware Workstation 冒烟测试</summary>

在宿主机的项目目录运行以下命令。脚本运行 Rust 单元测试，并把内嵌前端的 Tauri 调试版、sing-box 和测试入口放进 `target\vmware-smoke`。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\vmware\Build-Smoke.ps1
```

1. 在 VMware 中为 Windows 11 x64 客机保留 NAT，确认 VMware Tools 和 WebView2 Runtime 已安装。
2. 在 **VM Settings → Options → Shared Folders** 添加只读共享 `SurgeSmoke`，宿主机路径选 `target\vmware-smoke`。也可以直接把整个目录复制到客机。
3. 在客机打开 `\\vmware-host\Shared Folders\SurgeSmoke` 并双击 `Run-Smoke.cmd`。脚本用当前权限验证桌面端和 Tauri IPC，再通过一次 UAC 启动网络引擎测试，检查规则追踪、HTTP/SOCKS5、Clash 遥测、WinInet 系统代理以及 WinTun 路由和 HTTPS。结束时会停止内核并恢复原来的代理设置。

默认探测 `https://example.com/`。客机需要能通过 NAT 访问该站点。也可在客机执行 `Run-Smoke.cmd -ProbeUrl https://example.org/` 来使用其他可达的 HTTPS 地址。结果和客户端日志位于客机 `%LOCALAPPDATA%\SurgeVmwareSmoke`。测试版使用独立的应用数据目录，客机无需安装 Node.js、Rust 或 Vite。

从宿主机自动执行时，可以用 VMware Tools 的 Guest Operations 分别调用 `Invoke-Smoke.ps1`。在客机已登录的桌面会话里传入 `-LaunchOnly`，验证 WebView 和 Tauri IPC。网络引擎测试需要在已经拥有管理员权限的客机后台会话里执行同一脚本，省略 `-LaunchOnly`，这一阶段无需手动确认 UAC。两个阶段分别写入 `launch.log` 和 `smoke.log`。

</details>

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
