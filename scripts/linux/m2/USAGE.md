# M2 Production Transparent Bypass Gateway Lab

`gateway_prod_lab.py` exercises the real `surge-server netd` daemon, CLI (`gateway setup` / `recover --disable`), systemd hooks (`netd-protect` / `netd-sysctl` / `netd-stop-guard`), and verified `sing-box 1.14.7` binary inside 6 disposable private network namespaces (`router`, `gateway`, `managed1`, `managed2`, `unmanaged`, `upstream`) wrapped in an outer `unshare --net --mount --propagation private --pid --fork --kill-child --mount-proc` sandbox.

## Prerequisites

Run from Linux (or WSL2 Ubuntu-24.04) as root with:
- Python 3, `iproute2` (`ip`), `nftables` (`nft`), `util-linux` (`unshare`, `nsenter`, `mount`)
- Kernel support for `/dev/net/tun`, `nft_ct`, `nf_reject_ipv4`, and `nf_conntrack_netlink`
- Built Linux `surge-server` binary and official verified `sing-box` 1.14.7 binary

## Usage

```sh
python3 -B scripts/linux/m2/gateway_prod_lab.py \
  --server /absolute/path/to/surge-server \
  --sing-box /absolute/path/to/sing-box
```

Optional flags:
- `--timeout SECONDS` (default `180`)
- `--ip`, `--nft`, `--python3` to override tool paths

Exit codes:
- `0`: All scenarios **M2-01 through M2-11** passed
- `1`: Assertion or runtime failure
- `77`: Missing prerequisite (`[SKIP]`)

## Scenarios Covered (M2-01 – M2-11)

| ID | Verification Scope |
|---|---|
| **M2-01** | Coexistence with pre-existing `table ip host_fw`, SSH `:22`, and `127.0.0.53:53` (`systemd-resolved`); negative port 53 conflict detection for `0.0.0.0:53` and `<gateway_ip>:53` |
| **M2-02** | Refusal to set `ip_forward=1` before `netd-protect`; strict protect-before-forward startup with zero upstream leakage under continuous dual-client UDP blast |
| **M2-03** | Dual managed clients (`managed1`, `managed2`) TCP/UDP/DNS(UDP+TCP) through `surgetun0` -> `sing-box` -> SOCKS5 with real `sourceIP` verified in Clash `/connections`; `unmanaged` direct via `router`; approved LAN bypass (`10.99.0.10`); independent explicit-proxy / DNS / WebUI ACLs and `:1053` direct-bypass drop |
| **M2-04** | `SIGKILL sing-box` default `fail_closed` (0 upstream leaks including `8.8.8.8:53` & `gateway:53`), control paths intact, controlled restart + 3-tick watchdog recovery |
| **M2-05** | Independent DNS fault injection (`SERVFAIL`) triggering `DegradedFailClosed` (0 upstream DNS leaks) while `sing-box` stays alive, then automatic watchdog recovery |
| **M2-06** | Abrupt `SIGKILL` of subscribed management IPC client (`surge-webd` stand-in) without disrupting forwarding or watchdog |
| **M2-07** | `fail_open_direct` unreachable fallback DNS guard; valid `DirectFallback` SNAT + `startedAt`/`endedAt` history; established long-lived TCP receives immediate RST (0 SNAT leak) and continuous same-5-tuple UDP switches seamlessly from SNAT to SOCKS5 proxy via pure-Rust CTNETLINK purge (0 SNAT leak) |
| **M2-08** | High-risk trial confirmation & 3s independent auto-rollback in both `ProxyActive` and `FailClosed` states without losing fault policy or leaking packets |
| **M2-09** | `SIGKILL surge-netd` (`PR_SET_PDEATHSIG` kills `sing-box`, `surge_gateway` preserves block with 0 leaks), `netd-stop-guard`, restart auto-recovery to `ProxyActive`, and `gateway recover --disable` full cleanup (table `surge_gateway`, table `20532`, rule `32751`, original sysctls restored, `host_fw` intact) |
| **M2-10** | IPv6 bypass detection (`bypass_detected` + `partial_takeover` via LAN IPv6 route & MAC-correlated NDP) -> `unverified` (`partial_takeover`) -> manual `ipv4_only_confirmed` (`ipv4_only_protected`) |
| **M2-11** | Before/after host default namespace snapshot (`ip link`, IPv4/IPv6 `rule`/`route`, `nft list ruleset`, temp dir) confirming zero host pollution |
