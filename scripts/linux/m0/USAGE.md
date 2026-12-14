# M0 单网卡网关隔离实验用法

在 Linux 上从仓库根目录运行。需要 Python 3、iproute2、nftables、util-linux 的 `unshare` / `nsenter` / `mount`，以及支持网络命名空间、veth、bridge、IPv6、策略路由、nftables NAT 和 TUN 的内核。以具备 `CAP_SYS_ADMIN` 和 `CAP_NET_ADMIN` 的 root 运行。完整实验使用 sing-box 1.14.7 验证过的 TUN 和 SOCKS5 配置，需要 `/dev/net/tun`。

```sh
sudo python3 scripts/linux/m0/gateway_lab.py
sudo python3 scripts/linux/m0/gateway_lab.py --sing-box /absolute/path/to/sing-box
sudo python3 scripts/linux/m0/gateway_lab.py --baseline-only
```

在 Windows 的仓库根目录可运行 `wsl.exe -d Ubuntu-24.04 -u root -- python3 scripts/linux/m0/gateway_lab.py`。工具默认从实验进程的 PATH 查找，也可用 `--ip`、`--nft`、`--python3`、`--sing-box` 指定可执行文件。总限时默认 90 秒，可用 `--timeout` 调整。

Linux 网关、原路由和两台客户端共享隔离网桥。原路由通过独立链路连到本地上游。受管客户端的 IPv4 网关和 DNS 指向 `192.0.2.2`，未受管客户端继续通过原路由。实验将原路由作为受管客户端的 IPv6 默认网关，并在上游点对点链路填入 IPv6 邻居地址。IPv6 探针验证真实转发和旁路，RA、DHCP 和上游邻居发现不在实验范围内。

| 路径 | 上游观察到的 IPv4 来源 | DNS TCP/UDP 53 解析器 |
| --- | --- | --- |
| 未受管客户端经原路由 | `192.0.2.4` | `198.18.0.4` |
| 受管客户端经真实 sing-box TUN 和 SOCKS5 | `198.18.0.3` | `198.18.0.2` |
| 强停后显式启用单网卡直连和 SNAT | `192.0.2.2` | `198.18.0.4` |

TCP/UDP 服务回显实际对端地址和随机载荷。DNS 响应的两条 A 记录分别携带实际对端和监听地址，客户端校验请求 ID、应答内容和回程。网关用 nftables 计数器验证进出 TUN、SOCKS 出站和同接口直连回程。DNS 由 nftables 将网关 TCP/UDP 53 转到指定解析器，代理模式经 TUN 传送原始 DNS 报文。基线、代理和回滚场景复测回环 DNS stub 的 TCP/UDP 53。

上游用独立的 nftables 入站计数器分别记录受管客户端地址和网关 SNAT 地址的 IPv4 总包数，以及发往 TCP/UDP 回显端口或 DNS 53 的包数。先以通行流量为两种来源校准计数，再用只发送、无需读取应答的 UDP 回显和 DNS 探针验证入站观测。每次阻断同时测试网关 DNS 地址和直接上游 DNS 地址，要求上游总计数和分协议计数增量全部为零。显式阻断时还要求网关 DNS input 和 forward 丢弃计数增加。两次 `SIGKILL` 后，策略路由先拒绝已打标流量，网关的 input 和 forward 丢弃计数应保持稳定。`ECONNREFUSED` 会使场景失败。显式直连时还会用受管客户端的真实 SNAT 流量验证相同的上游计数。

回滚进程在安装黑洞路由后开始 3 秒计时。实验在故障窗口内检查路由和进程存活，验证未受管管理 HTTP 超时、受管管理 HTTP 仍可达。未确认时由计时器删除路由，恢复管理后复测阻断。及时确认时验证进程保留黑洞路由，再由实验驱动删除它以恢复环境。完整模式还在代理运行时重做未确认回滚，并在恢复管理后校验新的 TCP/UDP、DNS 和 TUN/SOCKS 计数。运行覆盖新建连接，连接迁移、生产健康检测、管理认证和实机物理网卡留待后续验证。

实验在独立 network、PID 和 mount namespace 下运行。所有接口、路由、防火墙、sysctl 和 sysfs 挂载都位于其中。实验使用随机 `/tmp/surge-m0-*` 目录，启动进程在正常结束、断言失败、触发总限时或收到 `SIGINT` / `SIGTERM` 后等待私有 PID namespace 退出，再清理目录。固定地址和规则名在每次运行的私有 namespace 内复用，可并发运行。

`[PASS]` 只表示对应断言已执行。`--baseline-only` 运行真实内核基线、观测校准、阻断和回滚，并输出 sing-box 项的 `[SKIP]`。退出码 `0` 表示所选场景通过，`1` 表示执行失败，`77` 表示前置依赖缺失，`130` 表示被中断。可用 `--timeout 1` 复跑总限时清理。保留 `[ENV]` 和每个场景的结果即可复核，无需访问外部网络。

在 util-linux 2.39.3 下，强制超时可能附带 `unshare: sigprocmask unblock failed: Invalid argument`。此时仍应按超时失败处理，并检查是否有清理警告或实验残留。详见 [M0 验收记录](../../../docs/linux-m0.md)。
