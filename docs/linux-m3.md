# M3 · Linux WebUI 管理

M3 在单二进制 `surge-server` 中交付非特权管理服务 `surge-server webd` 与一套跨桌面/平板/手机三断点自适应的 React WebUI，复用与 Windows 桌面端共享的业务模型，同时彻底剥离桌面专属 Tauri API 与生产模拟数据。

## 后端管理服务与安全边界

| 能力维度 | 实现要点 |
| --- | --- |
| 同源 HTTPS 与证书 | 基于 `hyper` + `tokio-rustls` + `rcgen`，独立于 MITM CA；支持自签 ECDSA 证书（附本机指纹核验）与自定义 PEM 证书热替换，拒绝过期证书 |
| 单管理员认证与限流 | 本机一次性初始化令牌（`bootstrap`）防止局域网抢注；密码采用 `Argon2id` 哈希；登录按真实对端 IP 限流（忽略 `X-Forwarded-For`）并防并发突发绕过 |
| 会话与跨站防护 | `__Host-surge_session` Cookie（`Secure` / `HttpOnly` / `SameSite=Strict`），强制校验 `Host`（非白名单返 `421`）、单值 `Origin` / `Sec-Fetch-Site` 与写操作 `X-Surge-Csrf` 令牌（`403`）；改密或注销全部会话立即吊销旧会话并断开 SSE |
| 版本化 API 与 SSE | 统一 `/api/v1/*` 接口，携带 `configVersion` 实现 `409 Conflict` 乐观并发控制；鉴权 SSE 事件流（URL 绝不携带密钥）支持 `Last-Event-ID` 增量重放、滞后 `snapshotRequired` 通知与慢消费者限时断连防槽位耗尽 |
| SSRF 与脱敏防线 | 三层防护覆盖 `RemoteResourceCache`（直连与回退 `internal-fetch-in` 均阻断私网/回环/元数据/宿主机全部接口 IP 含 IPv4-mapped IPv6，且允许 WebUI 监听 `:443` 时公网 HTTPS 正常拉取）、`sing-box` 解析后守卫及 `surge-mitm` 跨源改写守卫；配置导出与备份默认剥离位置参数凭据、WireGuard/Keystore 密钥、大小写不敏感 URL 凭据、敏感请求头及 CA 私钥 |
| 平台能力裁剪 | 显式返回 `/api/v1/capabilities`，5 项桌面专属命令（系统代理、托盘、UAC、打开目录、桌面更新器）在 Web 端固定返回 `404` |
| 静态资源嵌入 | 通过 `--features embed-webui` 在编译期预压缩嵌入 `dist/`，无需运行时 Node.js 或外部 Web 服务器，附带严格 CSP 与安全响应头 |

## 前端双适配与三断点响应式 WebUI

- **桌面 / Web 双适配**：`src/lib/bridge.ts` 显式区分 Tauri 桌面 IPC 与 `src/lib/webBridge.ts` 同源 HTTPS + SSE 客户端；生产 `dist/` 零顶层 `@tauri-apps/*` 静态导入、零 dev mock 残留、零 URL 密钥。
- **三断点外壳**：
  - 桌面（`1024 / 1280 / 1440 px`）：复用 Windows 七项导航侧栏与桌面布局；
  - 平板：按可用宽度折叠侧栏；
  - 手机（`360 / 375 / 390 / 430 CSS px`）：底部 5 项安全区导航（概览、请求、策略、配置、更多 → 规则/解密与脚本/设置），主要触控热区 ≥ 44×44 CSS px，全页无横向溢出。
- **关键交互与异常态**：
  - 首次初始化与登录门禁（`AuthGate.tsx`）；401 会话过期时内存保留编辑草稿（`draftStore.ts`），重登后核对版本再提交；
  - 全局状态堆叠条（`GlobalStatusStack.tsx`）实时呈现 60 秒网络试用倒计时、断线数据过期提示、网关分层健康告警；
  - `409 Conflict` 并发冲突处理弹窗（`ConflictModal.tsx`）与手机软键盘弹出时独立的配置保存条，确保小屏/横屏/软键盘下均可顺畅编辑与保存。

## 验收结果与验证边界

M3 已完成前后端实现、三轨道端到端联调、**三轮独立 UI/UX 与响应式复查（零剩余 P0/P1）** 及 **三轮独立后端代码与安全深度复查（零剩余 P0/P1）**。

### 已实测通过

| 维度 | 验证方式 | 结果 |
| --- | --- | --- |
| 后端安全与契约测试 | WSL2 Ubuntu 24.04 `cargo test -p surge-server --features embed-webui` | **52/52 `[PASS]`**（42 项单元测试 + 10 项 `webd_security_and_contract` 集成测试，覆盖未登录 `401`、bootstrap、Argon2id + `429` 限流、`__Host-surge_session`、`Host` `421`、`Origin`/CSRF `403`、SSE 重连与滞后 `snapshotRequired`、`409 Conflict`、脱敏、5 项桌面命令 `404`、WebUI `:443` 公网放行、302 与回退 `internal-fetch-in` SSRF 全拦截及 TLS 热替换） |
| 真实双进程端到端联调 | 真实 `surge-netd` + `surge-webd --features embed-webui`（WSL2） | **11/11 步 `[PASS]`**（嵌入式静态资源与 CSP、bootstrap 初始化、Unix Socket 网关与诊断、真实 `sing-box check`、SSE 实时事件、改密立即吊销会话并断开 SSE） |
| 前端类型检查、生产构建与边界核查 | Windows `pnpm build`（`tsc && vite build`）及静态扫描 | **0 错误**（3.23s）；0 处顶层 `@tauri-apps/*` 静态导入、0 处生产 mock 残留、0 处 SSE URL 密钥 |
| 嵌入式二进制编译 | WSL2 `cargo build -p surge-server --features embed-webui`（amd64 & arm64 交叉编译） | **零警告通过** |
| Windows 桌面兼容回归 | Windows `cargo test --workspace` | **全部通过**（`surge-conf` 31、`surge-engine` 144、`surge-mitm` 全部、`surge-uniffi` 8、`surge-windows-app` 26） |

### 尚未真机验证项

- 真机 iOS Safari 与 Android Chrome 浏览器在局域网 HTTPS 下的七页实机走查与桌面 1024/1280/1440 px 同数据截图对照（纳入 M4/M5 真机验收清单）。
