# M1 · Linux 无头服务

M1 的目标是在没有桌面环境的 Linux 上，用本机命令导入 Surge 配置、启动显式代理、单独切换本机 TUN，并在出错时恢复。局域网设备接管、故障策略和 WebUI 分别见[首版路线图](./linux-server-roadmap.md)的 M2、M3。测试期间保留原路由器和设备设置。

## 服务边界

本阶段只接受本机管理员通过 Unix 域套接字提交的配置。导入时由命令行读取文件，服务接收配置内容。未导入有效配置时，服务应保持待机。

| 接口 | 用途 |
| --- | --- |
| `/run/surge-server/control.sock` | 本机管理命令。服务用户与 root 可访问 |
| `127.0.0.1:6152` | HTTP 和 SOCKS5 混合入口 |
| `127.0.0.1:6153` | SOCKS5 入口 |
| `127.0.0.1:19090` | 内部控制接口，仅供服务核对内核就绪状态 |

回环地址上的代理可被服务器上的其他本机用户使用。多用户主机部署前须评估这一点。不要把这些端口映射到局域网或公网。

M1 复用共享解析器和编译器，单独管理本机子进程和配置快照。桌面运行时会自动拉取远程资源，还能启动解密和脚本。本阶段的服务不启动这些任务。启用 TUN 时也不应让脚本、订阅或网页处理进程获得网络管理权限。

**本机 TUN 的范围**限于本机 IPv4。路由规则应保留已有非默认路由、管理连接回包以及其他设备的转发路径。IPv6、主动绑定源地址的应用和其他策略路由可能绕开 TUN。关闭 TUN 或代理异常退出后，本机流量可能重新按原路由直连。M2 针对受管设备的故障阻断策略不适用于本机。

## 准备 sing-box

M1 使用 [sing-box 1.14.7 官方 Linux 发行件](https://github.com/SagerNet/sing-box/releases/tag/v1.14.7)。按服务器架构选择压缩包。先核对归档，再解压并单独核对 `sing-box` 可执行文件。校验值来自[该版本的官方资产](https://api.github.com/repos/SagerNet/sing-box/releases/tags/v1.14.7)及通过校验后解压的文件。自行编译的同版本文件摘要也可能不同。

在空目录中用普通用户运行以下命令。只要有一步失败就停止。服务启动时还会按[内置摘要](../crates/surge-server/src/kernel.rs)校验已安装的二进制。不要为 sing-box 设置文件能力或 set-ID 位。

```sh
(
  set -eu
  case "$(dpkg --print-architecture)" in
    amd64)
      arch=amd64
      archive_sha=f75e976ec0159c7d4734708d66247303a3f5c923614aa37c5764bfd82e57b97a
      binary_sha=9e78e52b356858f8175d60277010067b0962c85d80b07a9e641e9653153c3649
      ;;
    arm64)
      arch=arm64
      archive_sha=281d1ac13395622b14c79db146403fdae6d16b1eb7ac421dfbc29e55a6e0d54a
      binary_sha=d631772a3b383482d1cf93aaf102863f322810260b792cd3e46e8f28c51bf846
      ;;
    *) exit 1 ;;
  esac
  name="sing-box-1.14.7-linux-$arch"
  curl -fL --proto '=https' --proto-redir '=https' -o "$name.tar.gz" \
    "https://github.com/SagerNet/sing-box/releases/download/v1.14.7/$name.tar.gz"
  printf '%s  %s\n' "$archive_sha" "$name.tar.gz" | sha256sum -c -
  tar -xzf "$name.tar.gz" "$name/sing-box" "$name/LICENSE"
  printf '%s  %s\n' "$binary_sha" "$name/sing-box" | sha256sum -c -
)
```

## 在独立测试机上安装

以下步骤会创建系统账户、安装文件并启动服务。准备一台使用 systemd 的 Debian 或 Ubuntu 测试机，装好 Rust 稳定版、C 构建工具、`curl` 和 `iproute2`。在仓库根目录执行，将 `kernel_dir` 指向上一步已校验的解压目录。

```sh
(
set -eu
kernel_dir="/path/to/sing-box-1.14.7-linux-$(dpkg --print-architecture)"
cargo build --release -p surge-server
sudo install -Dm0755 target/release/surge-server /usr/bin/surge-server
sudo install -Dm0755 "$kernel_dir/sing-box" /usr/lib/surge-server/sing-box
sudo install -Dm0644 packaging/linux/systemd/surge-server.sysusers /usr/lib/sysusers.d/surge-server.conf
sudo systemd-sysusers /usr/lib/sysusers.d/surge-server.conf
sudo -u surge-server /usr/bin/surge-server verify-kernel
sudo install -Dm0644 packaging/linux/systemd/surge-server.service /etc/systemd/system/surge-server.service
sudo systemctl daemon-reload
sudo systemctl start surge-server.service
sudo surge-server status
)
```

[基础单元](../packaging/linux/systemd/surge-server.service)用[专用用户](../packaging/linux/systemd/surge-server.sysusers)运行，默认不授予网络管理能力。第一次验证成功后，可用 `sudo systemctl enable surge-server.service` 设置开机启动。

## 验收方法

沿用 [M0 的隔离原则](./linux-m0.md)。在独立网络命名空间内运行真实服务和 sing-box，使用本地应答服务及模拟上游区分流量路径。测试前后核对默认命名空间，禁止在宿主机上开启测试 TUN。

| 场景 | 必须观察到的结果 |
| --- | --- |
| 首次启动 | 无需图形环境，配置尚未导入时不会意外开放代理。错误架构、版本或摘要的内核被拒绝 |
| 导入与分流 | HTTP 与 SOCKS5 可用。由终点和中继分别记录直连、命中代理的请求，拒绝路径未到达目标 |
| 更新失败 | 语法错误、无法解析的关键策略或内核拒绝的配置不能覆盖已验证版本。失败后复测原出口，重启后结果一致 |
| 本机 TUN | 启用后无显式代理的本机请求按策略分流，停用后恢复原路径。显式代理仍可用，已有路由及转发流量不应被接管 |
| 本机恢复 | 可从控制台撤销变更。管理进程退出或内核意外终止后，核对进程、接口、路由及策略规则，再验证重启行为 |
| 平台回归 | Windows 基线继续通过，Android 的编译目标、路由和包名规则保持既有语义。分别记录实际运行的平台和测试范围 |

## 验收结果与验证边界

M1 已完成实现、两轮独立代码与架构复查（首轮 5 项 P0、6 项 P1、4 项 P2 全部关闭，终审无 P0/P1 阻断项）及独立全量验证。本机 TUN 使用固定设备 `surgetun0`（`172.19.0.1/30`）、独立路由表 `20530` 与紧邻 `main (32766)` 之前的 IPv4 策略规则优先级 `32762–32765`；状态记录采用强类型枚举与固定白名单 `ip` 参数，杜绝跨 UID 提权风险。

### 已实测通过

| 平台 / 维度 | 验证内容 | 结果 |
| --- | --- | --- |
| 依赖边界与格式 | `cargo tree -p surge-conf`、`cargo fmt --all -- --check` | `surge-conf` 零 OS 特定依赖；代码格式检查通过 |
| Windows (x86_64) | `cargo test --workspace`（含 `m0_windows_baseline`、`m1_compile`、Android 包名规则） | 232 passed / 0 failed / 9 ignored |
| Linux amd64 (WSL2 Ubuntu 24.04) | `cargo test -p surge-conf -p surge-engine -p surge-server --no-default-features`、真实 `sing-box 1.14.7` `m1_compile`、`cargo build -p surge-server` | 185 passed / 0 failed（含 8 项 `platform::linux` 单测与 9 项 `surge-server` 单测）；真实内核校验通过；零编译警告 |
| Linux amd64 隔离实验 | `scripts/linux/m1/service_lab.py`（私有 net/pid/mnt 命名空间 + 只读 `/proc/sys` 严格 `rp_filter=1`） | 29/29 `[PASS]`，覆盖内核负向校验、HTTP/SOCKS5/原始 IPv4 & UDP 分流、本机 TUN 路由隔离（非默认路由、自定义表 `31000/20531`、转发 `iif`、绑定源 IP 管理回包）、配置拒收与损坏快照回退、`SIGKILL sing-box` / `SIGTERM` / `SIGKILL` 清理、陈旧 `control.sock` 离线状态、跨 UID `recover` 属主保留与恶意状态文件拒绝；宿主机网络快照前后完全一致，无残留进程或临时目录 |
| systemd 校验与瞬态沙箱 | Ubuntu 24.04 (`systemd 255`) 与 Ubuntu 22.04 (`systemd 249`) `systemd-analyze verify`；Ubuntu 24.04 `systemd-run` 全沙箱无 `CAP_NET_ADMIN` + `RestrictAddressFamilies=... AF_NETLINK` | 两版本单元与 drop-in 合并零语法错误；无 `CAP_NET_ADMIN` 沙箱下 `AF_NETLINK` 打开成功、`sing-box check` 通过且回环监听可达 |

### 仅交叉编译 / QEMU 模拟

- **Linux arm64 (`aarch64-unknown-linux-gnu`)**：`cargo build -p surge-server --target aarch64-unknown-linux-gnu` 零警告生成有效 AArch64 PIE ELF；QEMU user-mode 下 `surge-server --help` 与 `verify-kernel` 通过（合法 arm64 `sing-box 1.14.7` 放行，错架构 amd64 与篡改副本均被拒绝）。

### 尚未真机验证项

- 真实 Linux 物理机或独立 VM（非 WSL2 内核）上的完整 systemd 常驻安装、`Restart=on-failure`、`ExecStopPost` 及 `tun.conf` drop-in（`BindPaths=/dev/net/tun`、`DeviceAllow`、`CAP_NET_ADMIN`）端到端启停；
- 真实 Linux ARM64 硬件或 VM 上的完整运行时、本机 TUN 路由表与 `service_lab.py` 实测；
- Windows 侧配置 `M0_SING_BOX` / `SURGE_TEST_SING_BOX` 环境变量后的 9 项 `ignored` 真实内核集成测试。
