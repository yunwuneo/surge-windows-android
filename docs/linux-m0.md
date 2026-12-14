# M0 · 隔离网关与兼容基线验收

M0 验证单网卡旁路网关的关键假设，记录 [首版路线图](./linux-server-roadmap.md) 进入 M1 所需的证据。Windows 行为基线固定为 `dcc0bea`。隔离网络中的测试地址、进程和路由仅用于实验。

## 准入结论

**M0 达到 M1 准入条件。** Windows 脱敏基线和 Linux 单网卡隔离原型均已通过独立复测与代码复查。Linux 复查确认上游计数能发现单向泄漏，管理变更可按确认状态回滚，退出清理与日志隔离已加固。后续可据此开发无头服务，保留 sing-box TUN、Linux 策略路由和 nftables 路线。

本阶段的结论仅适用于隔离拓扑内的新建连接。IPv6 经原路由绕行已经复现，Windows 规则求值与编译出口也存在差异。两项均已列入后续实现约束。本阶段没有部署生产网关或更改现有客户端行为。

## Linux 测试环境与预检

预检通过。测试平台为 WSL2 上的 Ubuntu 24.04.4 LTS amd64，内核 `6.6.87.2-microsoft-standard-WSL2`。工具版本为 util-linux 2.39.3、iproute2 6.1.0、nftables 1.0.9、Python 3.12.3。以下仅记录实验环境能力，不代表 Debian、arm64 或物理网卡验收结果。

| 预检项 | 观察结果 |
| --- | --- |
| 隔离与链路 | 独立的网络、挂载、PID 命名空间内初始仅有回环接口，路由表为空。可创建网桥和两对 veth |
| IPv4 转发与回程 | UDP 请求及应答分别命中正反向转发规则。masquerade 命中 1 包，接收端观察到源地址 `198.51.100.1`，发送端收到应答 |
| TUN | `TUNSETIFF` 与 `ip tuntap` 创建和删除均成功。继承的宿主 sysfs 看不到新接口的 `tun_flags`，在私有挂载命名空间内重新挂载 sysfs 后可读取。禁止在宿主挂载空间执行此调整 |
| 数据面依赖 | 已核对 [sing-box 1.14.7 官方发布资产](https://api.github.com/repos/SagerNet/sing-box/releases/tags/v1.14.7) 的 Linux amd64 归档，SHA-256 为 `f75e976ec0159c7d4734708d66247303a3f5c923614aa37c5764bfd82e57b97a`。该值对应压缩归档，不适用于解压后的可执行文件 |

## 单网卡实验

[实验入口](../scripts/linux/m0/gateway_lab.py) 创建私有网桥与 5 个节点，分别代表原路由、Linux 网关、受管设备、未受管设备和测试上游。[探针](../scripts/linux/m0/fixtures.py) 从应答中读取实际源地址、DNS 监听地址，并检查回包。上游位于隔离环境内，使用真实 sing-box TUN 与 SOCKS5 进程，无需连接公网。

**加固版独立复测通过 18 项，跳过 0 项，退出码 0，用时 51.07 秒。** 下表记录本轮观测值。除阻断时应为零的上游增量外，包数用于核对流向，重跑时可能因 TCP 时序变化而略有不同。

| 核验点 | 实测证据 |
| --- | --- |
| 计数器有效 | 上游从受管源和网关源各收到 13 个 IPv4 包，TCP、UDP、DNS/TCP、DNS/UDP 均有命中。两种源的只发 UDP 回显与只发 DNS 探针均各命中 1 包 |
| 四次显式阻断 | 初始、两次管理变更后、结束直连后，两组上游计数均无新增。每次网关 DNS 输入丢弃计数增量为 1、2，转发丢弃计数增量为 1、2、1、2 |
| 两次强停 | 每次均有 9 个打标包，策略表只剩不可达路由。包在进入输入或转发链前已被拒绝，两条链的丢弃计数及两组上游计数均无新增 |
| 回滚后转发 | 未确认的管理变更自动撤销后，新建 TCP、UDP 和 DNS 请求均成功。TUN 去程、回程和 SOCKS 出站计数分别增加 12、12、28 |

**阻断证据**。先让已知流量到达上游，校准受管客户端和网关 SNAT 两个来源的入站计数，再发出无需回包的 UDP 和 DNS 探针。阻断时同时核对上游 IPv4 总包数和各协议计数的增量。仅有客户端超时不能证明阻断。加固时构造的反例中，客户端超时，上游仍记录到 2 个单向 DNS 包，测试按预期失败。端口未监听导致的连接拒绝也会使测试失败。

| 路径 | TCP 和 UDP 上游看到的来源 | DNS 查询的实际解析器 |
| --- | --- | --- |
| 未受管，走原路由 | `192.0.2.4` | `198.18.0.4` |
| 受管，开启代理 | `198.18.0.3` | `198.18.0.2` |
| 强停，默认阻断 | 上游受管地址与 SNAT 地址的 IPv4 入站计数增量均为 0 | 经网关和直接访问测试上游的 TCP/UDP 53 均未到达 |
| 强停，显式允许直连 | `192.0.2.2`，经网关同一接口转发并转换源地址 | `198.18.0.4` |
| 恢复代理 | `198.18.0.3` | `198.18.0.2` |

- **阻断与恢复**。固定受管客户端的 IPv4 下一跳为 `192.0.2.2`。预置策略路由中的不可达缺省路由和默认拒绝转发的规则。第一次强停代理后验证阻断，保留局域网 HTTP 管理入口和未受管设备直连。第二次强停后由实验驱动检查备用路径并显式切换直连。恢复代理前重新阻断，最终检查代理路径和解析器。
- **管理回滚**。独立进程安装黑洞路由后开始 3 秒计时。窗口内核对路由生效和计时进程存活，未受管设备的管理 HTTP 超时，受管设备仍可访问。及时确认时保留路由，再由实验驱动撤销。未确认时由计时器撤销，分别在原有阻断和活动代理两种状态下核对管理恢复、回环 DNS 及预期转发行为。实验窗口不决定生产系统的确认时长。
- **IPv6 边界**。在基线、TUN 运行和首次强停之后，受管设备的 IPv6 TCP 均通过原路由 `2001:db8:1::1` 到达上游。即便 Linux 已阻断受管 IPv4，IPv6 仍然可达。这里实测了静态路由绕行，未模拟 RA 或 DHCP。后续 WebUI 应将此类环境标为部分接管。
- **适用范围**。流量探针只测新连接。实验中的 DNS 通过 nftables 转发至测试解析器，管理入口为 HTTP 探针。未验证生产 DNS 服务、HTTPS 登录、已有连接迁移、断电或生产级的故障自动检测。

### 复现 Linux 实验

按 [用法与依赖](../scripts/linux/m0/USAGE.md) 准备已核验的 Linux sing-box，并在仓库根目录运行下列命令。示例假定可执行文件已在 WSL 的 PATH 内，否则使用 `--sing-box` 指定其 Linux 绝对路径。

```powershell
wsl.exe -d Ubuntu-24.04 -u root -- python3 -B scripts/linux/m0/gateway_lab.py
```

仅完整运行并通过全部断言才计入网关验收。`--baseline-only` 跳过代理及其故障场景。指定不存在的内核路径返回 77，设置 `--timeout 1` 返回 1。加固版自检中，启动时发送 SIGINT、回滚时发送 SIGTERM 均返回 130。退出后检查默认命名空间接口、路由、策略规则和 nftables 快照，未发现变化或实验进程、临时工作目录残留。

强制 1 秒超时时，util-linux 2.39.3 可能输出 `unshare: sigprocmask unblock failed: Invalid argument`。最小复现确认 [unshare 回收子进程后](https://github.com/util-linux/util-linux/blob/v2.39.3/sys-utils/unshare.c#L984-L1006) 尝试重设 SIGKILL 的处理方式，glibc 返回 EINVAL。两次复测均返回预期的超时失败码 1，无残留进程、命名空间或工作目录。完整运行未出现该诊断。若无法读取 procfs 的 `children` 条目，启动器会终止本次实验的监督进程，借助 `unshare --kill-child` 触发命名空间回收。

针对清理分支另行复测 `--baseline-only --timeout 1`。对照组正常读取 `children`，两组故障注入分别触发 `FileNotFoundError` 和 `PermissionError`，均走到 `--kill-child` 兜底路径。三组均按预期报告 `exceeded 1s timeout` 并退出 1，工作目录、进程与私有命名空间均已清理，默认网络快照一致。本轮仅验证启动器，不启动 sing-box。

## 结果判定

| 场景 | 通过条件 | 不能据此推断的能力 |
| --- | --- | --- |
| 同网卡进出 | 受管客户端 TCP、UDP 都收到正确回包，出口可区分，未受管客户端仍走原路由 | 真实交换机、物理网卡的吞吐与长期稳定性 |
| DNS | 受管设备向网关地址的 UDP 和 TCP 53 查询均收到期望答案，能区分正常和故障路径 | 能强制所有应用使用指定解析器 |
| IPv6 | 受管客户端经原路由的 IPv6 绕行可复现，可与 IPv4 路径区分 | 已有双栈接管或自动发现原路由广播的能力 |
| 强停代理，默认阻断 | 上游没有收到受管设备的直连请求或 DNS 查询，未受管设备及局域网管理仍可达。先验证收包计数能识别放行流量 | 整机失电时能维持网关服务 |
| 强停代理，允许直连 | 受管流量可识别为直连，备用 DNS 生效，恢复后重新走受管路径 | 已实现生产级健康监测与自动切换 |
| 错误变更 | 故障窗口内确认黑洞路由生效。无确认时独立计时器恢复路径，分别复验管理可达性、原有阻断和活动代理转发 | 生产 WebUI 已有断线保护 |
| Windows 配置 | 测试固定脱敏输入、模块来源、编译与警告预期，区分编译结果和实测请求 | Linux 已实现等价运行时 |

## 对后续实现的约束

| 阶段 | 从 M0 实验得到的要求 |
| --- | --- |
| M1 无头服务 | 复用同一组脱敏配置，分别对照规则求值和实际编译出口。启动前检查关键节点缺失导致的直连回退。将实验用特权与服务权限分开，管理服务不得继承实验所需的 root 权限 |
| M2 网关 | 保留独立于 sing-box 生命周期的阻断规则。验证主机现有规则共存、已建立连接和旧 NAT 条目的行为。用真实 DNS 服务补测端口冲突与解析器故障，再测试物理网卡和原路由 RA |
| M3 WebUI | 分开显示代理进程状态、IPv4 接管状态和 IPv6 覆盖范围。网络试用超时由服务端执行撤销，恢复后复核管理连接和实际转发 |

## 桌面命令范围

[命令对照表](./linux-m0-commands.md) 与 [注册表](../src-tauri/src/lib.rs) 的 55 个命令已做集合与数量对照，含 36 项共享行为、14 项平台替代、5 项桌面或开发专属命令。后续增删注册项时同步复核。

## Windows 基线

Windows 11 x64（10.0.26300）与 sing-box 1.14.7 上，[三项编译与规则测试](../crates/surge-engine/tests/m0_windows_baseline.rs) 和 [一项可选回环测试](../crates/surge-engine/tests/m0_windows_loopback.rs) 均通过。输入为 [主配置](../crates/surge-engine/tests/fixtures/m0/baseline.conf)、[参数化模块](../crates/surge-engine/tests/fixtures/m0/override.sgmodule) 和 [追踪预期](../crates/surge-engine/tests/fixtures/m0/trace.json)。样例行号是断言的一部分。

| 场景 | 核验结果 | 证据范围 |
| --- | --- | --- |
| `direct.m0.test` | 主配置第 29 行优先于模块中的拒绝规则，直连回环 HTTP 服务 | 实际 HTTP 请求与实时连接 |
| `through.m0.test` | 主配置第 30 行经 M0 Select → M0 Relay，回环模拟上游收到 CONNECT | 实际 HTTP 请求与实时连接 |
| `module.m0.test` | 模块参数替换后命中 M0 Module 第 6 行并直连。停用模块后命中主配置第 40 行 FINAL | 启用时实测，停用后为规则求值 |
| `blocked.m0.test` | 选中 REJECT 时请求遭拒绝 | 回环请求 |
| DNS | 静态 Host 返回 `127.0.0.1`，`local-dns.m0.test` 经测试 UDP 上游返回 `192.0.2.53` | 实际 SOCKS5 UDP 查询，测试上游端口动态分配 |
| 策略、降级与诊断 | 规则、全局、直连模式，策略切换，DNS 分流与通配 Host。load-balance、subnet 编译为 selector，检查跳过节点和规则、规则集缺失与 URL 脱敏 | 编译结果和诊断断言 |

**需要在 Linux 导入时拦截的差异**：`missing-node.m0.test` 的规则求值返回 `M0 Snell`，该节点被跳过后，编译路由指向 `DIRECT`。此项未发出实际请求。M0 记录基线并保留现有生产行为。Linux 应在启用前显示受影响的规则和有效出口，禁止因缺失关键节点而无提示直连。网关的进程故障阻断机制无法识别这种编译期回退。

### 回归和负向验证

**Windows 基线通过独立复查。** 已核对 DNS 原目标与上游分离、DoH 测试端口预留、覆写前的配置断言、控制器就绪超时及子进程回收，未发现影响 M0 的遗留问题。

- `cargo test --locked --offline -p surge-engine` 通过 137 项，默认忽略 8 项，失败 0 项。137 项中含 3 项 M0 基线。单独启用回环用例后，M0 专项共 4 项通过。两个测试文件通过 `rustfmt --check --edition 2021`。
- DNS 请求的原目标使用独立的无应答 UDP 端口，与模拟上游分开。负向验证时临时去掉 DNS 劫持规则，两条路径都被检测到原样转发，原目标分别收到 32 和 35 字节，两次测试均如期失败。正式用例保留劫持规则。
- 错误返回、断言 panic、场景超时和控制器就绪超时均验证子进程退出、临时目录清除。绕过 Rust 析构时 Windows Job Object 终止了已加入的进程，临时目录由复测脚本清理。进程创建至加入 Job Object 之间仍有短暂窗口。

### 复现 Windows 测试

在仓库根目录使用 PowerShell，Rust 依赖须已缓存。第一条命令无需外部内核。第二组命令使用本机已验证的 sing-box 可执行文件，按实际安装位置调整。仅在显式选入时才运行回环测试。

```powershell
cargo test --locked --offline -p surge-engine --test m0_windows_baseline

$previous = $env:M0_SING_BOX
try {
    $env:M0_SING_BOX = Join-Path $env:LOCALAPPDATA 'io.surgewin.desktop\bin\sing-box.exe'
    cargo test --locked --offline -p surge-engine --test m0_windows_loopback -- --ignored --nocapture
} finally {
    $env:M0_SING_BOX = $previous
}
```

实验只覆盖 IPv4 回环，不启用系统代理或 TUN。公网出口、DoH、IPv6 和真实应用进程匹配没有在 Windows 上实测。
