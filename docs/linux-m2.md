# M2 · 生产旁路网关

M2 在 [M1 无头服务](./linux-m1.md) 基线上完成单网卡局域网旁路网关的生产级实现：引入特权隔离的双守护进程架构，将受管设备接管、独立 `nftables` 防护表、策略路由、已建立连接跟踪（CTNETLINK）清理、DNS 冲突预检、独立看门狗与 60 秒网络试用回滚全部接入统一运行时。

## 架构与权限边界

| 进程 / 组件 | 运行身份 | 权限边界 | 职责范围 |
| --- | --- | --- | --- |
| `surge-server netd` | `surge-net` | 仅需 `CAP_NET_ADMIN`（按需） | 管理 `sing-box` 数据面子进程、`table ip surge_gateway`、策略路由表 `20532`、CTNETLINK 清理、看门狗健康探测与 60 秒试用回滚 |
| `surge-server webd` | `surge-web` | 零网络管理能力（仅按需 `CAP_NET_BIND_SERVICE` 绑定 `:443`） | 负责 HTTPS 管理面、配置/订阅/MITM/脚本/SSE，经 `/run/surge-net/netd.sock` 强类型 IPC 与 `netd` 通信 |
| `/run/surge-net/netd.sock` | `surge-net:surge-net-ipc` (`0750` / `0660`) | `SO_PEERCRED` 校验调用方 UID | 仅接受有限强类型命令；`EmergencyRecover` / `ForceDisableGateway` 仅允许 `root` 与 `surge-net`，拒绝 `surge-web` 与陌生 UID |

- **既有配置与防火墙共存**：旁路网关仅操作专属表 `table ip surge_gateway`（全部基础链 `policy accept`），绝不清空宿主机既有 `nftables` 规则，不干扰 Docker、SSH、既有路由或未受管设备。
- **零泄漏启动与回滚**：先安装阻断与保护规则再启用转发；切换代理/直连或恢复代理时通过 `ct mark` 代次门禁与纯 Rust `NETLINK_NETFILTER` CTNETLINK 双重清理旧直连流，杜绝存量 TCP/UDP 连接继续直连绕过；`disabled -> enabled` 试用期间若 `surge-netd` 异常退出，重启时自动识别并清理残留表与策略路由。
- **独立看门狗与 DNS 解耦**：默认探测域名 `watchdog.surge.invalid` 绑定 `dns-local`（不经代理节点出站），单节点超时按策略处理、不误触发全网降级；`gateway-dns-in` 监听非特权内部端口（默认 `:1053`）配合 `nftables redirect` 接管受管设备 TCP/UDP 53，同时提供 53 端口占用预检与 `systemd-resolved` 共存支持。
- **IPv6 绕行提示**：主动检测局域网 IPv6 路由与 DNS 绕行风险；未确认收口时标记为“部分接管”，不宣称双栈已完全保护。
- **高风险网络变更试用**：修改网卡、受管范围、网关/WebUI/显式代理 ACL 或故障策略时进入 60 秒试用期；独立于浏览器的计时器到期未确认自动回滚至上次已确认配置。纯 ACL 变更保持 `activeEpoch` 不变，不断开存量受管连接。

## 部署单元与运维文件

- [surge-netd.service](../packaging/linux/systemd/surge-netd.service)
- [surge-webd.service](../packaging/linux/systemd/surge-webd.service)
- [surge-server.sysusers](../packaging/linux/systemd/surge-server.sysusers)（创建 `surge-server`、`surge-net`、`surge-web` 与 `surge-net-ipc` 组）
- [M2 隔离验收脚本](../scripts/linux/m2/gateway_prod_lab.py)

## 验收结果与验证边界

M2 已完成实现、三轮独立代码与安全深度复查（首轮 4 项 P0 / 12 项 P1 / 5 项 P2、第二轮 2 项 P0 / 4 项 P1 / 4 项 P2 及终审 1 项 P1 / 2 项 P2 边界全部闭环）及隔离实测。

### 已实测通过

| 维度 | 验证方式 | 结果 |
| --- | --- | --- |
| 6 命名空间隔离实测 (`M2-01` ~ `M2-15`) | WSL2 Ubuntu 24.04 (root) `python3 -B scripts/linux/m2/gateway_prod_lab.py` | **15/15 `[PASS]`**：双受管设备真实源 IP、既有防火墙/SSH/`systemd-resolved` 共存、启动与强杀零直连泄漏、DNS 独立故障探测、CTNETLINK 清理旧直连流无缝切回代理 + 旧 TCP RST、纯 ACL 试用/回滚保持 `activeEpoch` 不断存量连接、60 秒试用超时独立回滚、强杀 `surge-netd` 保持阻断、单黑洞代理 + `fail_open_direct` 不误降级、IPv6 绕行检测、`SO_PEERCRED` 跨 UID 权限边界（`M2-15`）及宿主机默认命名空间零污染 |
| M1 无头服务回归 | WSL2 Ubuntu 24.04 (root) `python3 -B scripts/linux/m1/service_lab.py` | **29/29 `[PASS]`** |
| 真实 `sing-box 1.14.7` 内核校验与运行态实测 | WSL2 Ubuntu 24.04 `SURGE_TEST_SING_BOX=... cargo test -p surge-engine --lib -- --ignored --test-threads=1` | **10/10 `[PASS]`**（含 Linux Server SSRF / 管理面守卫、运行期 `DIRECT` / 自动直连组守卫与 `:443` 公网放行实测） |
| 跨平台核心与格式检查 | Windows `cargo fmt --all -- --check`、`cargo tree -p surge-conf`、`cargo test --workspace`；WSL2 `cargo test -p surge-conf -p surge-engine -p surge-server --features embed-webui` | **全部通过、零编译警告**；`crates/surge-conf` 保持零 OS 特定依赖 |
| systemd 单元校验 | `systemd-analyze verify` & `systemd-sysusers --dry-run` | 3 个 `.service` 单元与 `surge-server.sysusers` 零语法/配置错误 |

### 仅交叉编译 / 尚未真机验证项

- **Linux arm64 (`aarch64-unknown-linux-gnu`)**：已完成 `cargo build -p surge-server --features embed-webui --target aarch64-unknown-linux-gnu` 交叉编译，尚未在真实 ARM64 物理机/VM 上执行完整内核态转发实测；
- **真实物理机 / 独立 VM 网卡转发**：尚未在非 WSL2 内核的 Debian 12/13 与 Ubuntu 22.04/24.04 LTS 独立主机上完成双设备物理网卡长稳与断电恢复实测（纳入 M4/M5 阶段收口）。
