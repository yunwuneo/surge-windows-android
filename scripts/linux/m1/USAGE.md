# M1 service lab

`service_lab.py` runs the Linux service and `sing-box` in a disposable network, mount, and PID namespace. The host network namespace is only read for before and after snapshots. The lab creates a private veth pair, gives the service namespace the default route through `192.0.2.2`, and starts the existing fixture endpoints in a second private namespace. The peer has no default route and IPv4 forwarding stays disabled. No test traffic uses an external network.

Run this from WSL Ubuntu-24.04 as root. Build `surge-server` for Linux and use the verified `sing-box` 1.14.7 binary. Pass absolute Linux paths to both executables.

```sh
python3 -B scripts/linux/m1/service_lab.py \
  --server /absolute/path/to/surge-server \
  --sing-box /absolute/path/to/sing-box
```

For a prepared M1 WSL toolchain environment (`$M1_ENV_DIR`), load its toolchain first and run the lab through `sudo`:

```sh
source "$M1_ENV_DIR/env.sh"
sudo -- python3 -B scripts/linux/m1/service_lab.py \
  --server /absolute/path/to/surge-server \
  --sing-box "$M1_ENV_DIR/sing-box/sing-box-1.14.7-linux-amd64/sing-box"
```

The script has a 150 second whole-run deadline. `--timeout SECONDS` changes it. Missing Linux tools, TUN support, or executable inputs print `[SKIP]` and return 77. A failed assertion or command prints `[FAIL]` and returns 1. Every run uses a fresh `/tmp/surge-m1-*` directory and removes it after stopping namespace processes.

The scenarios cover kernel verification negative checks (tampered SHA-256, setuid, overly broad permissions, and untrusted ownership), idle startup, import and direct/relay/reject decisions over HTTP, SOCKS5, and raw IPv4/UDP, TUN enable and disable, routing isolation (main non-default routes, custom policy table `31000`/`20531`, forwarded `iif`, and bound management replies), main-route restoration, invalid profile rejection, missing egress rejection, rollback, corrupt active snapshot fallback, daemon restart, `SIGKILL sing-box` recovery, `SIGTERM` and `SIGKILL` daemon cleanup with stale `control.sock` offline status, simulated `ExecStopPost` via `cleanup-tun`, offline `recover`, cross-UID `recover` ownership preservation, and malicious `linux-local-tun.json` rejection. TUN is checked at `surgetun0` with `172.19.0.1/30`, policy table `20530`, and IPv4 rule priorities `32762`–`32765`. The routing fixture deliberately has no `tun-included-routes` override because this stage tests the local IPv4 default route.
