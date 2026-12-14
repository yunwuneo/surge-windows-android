"""Run M2 production transparent bypass gateway acceptance tests (M2-01..M2-11)
inside disposable isolated network, PID, and mount namespaces.
"""

import argparse
import grp
import json
import os
import pwd
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

sys.dont_write_bytecode = True
import fixtures as net

SCRIPT = Path(__file__).resolve()
FIXTURES = SCRIPT.with_name("fixtures.py")
NS_TYPES = ("net", "pid", "mnt")
AUTO_TIMEOUT = 180
MISSING = 77
UPSTREAM_TABLE = "m2_observe"
HOST_FW_TABLE = "host_fw"
SURGE_TABLE = "surge_gateway"
GATEWAY_TABLE_ID = "20532"
GATEWAY_RULE_PRIO = 32751
CONTROLLER_SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

M2_PROFILE = f"""[General]
dns-server = {net.PRIMARY_DNS}
ipv6 = false
loglevel = info

[Proxy]
Relay = socks5, {net.SOCKS}, {net.SOCKS_PORT}, udp-relay=true

[Proxy Group]
Proxy = select, Relay

[Rule]
DOMAIN-SUFFIX,m2.test,DIRECT
IP-CIDR,{net.PRIMARY}/32,Proxy,no-resolve
FINAL,Proxy
"""

M2_BLACKHOLE_PROFILE = f"""[General]
dns-server = {net.PRIMARY_DNS}
ipv6 = false
loglevel = info

[Proxy]
Blackhole = socks5, {net.UNREACHABLE_DNS}, {net.SOCKS_PORT}, udp-relay=true

[Proxy Group]
Proxy = select, Blackhole

[Rule]
FINAL,Proxy
"""


class LabError(RuntimeError):
    pass


class MissingDependency(LabError):
    pass


def need(condition, message):
    if not condition:
        raise LabError(message)


def ns_ids(pid):
    return [os.readlink(f"/proc/{pid}/ns/{kind}") for kind in NS_TYPES]


def child_guard():
    need(
        os.environ.get("SURGE_M2_NETNS") == ns_ids(1)[0] != ns_ids("self")[0],
        "lab workers require the isolated launcher",
    )


def checked(argv, *, timeout=10, env=None, input=None):
    try:
        result = subprocess.run(
            argv, text=True, capture_output=True, timeout=timeout, env=env, input=input
        )
    except subprocess.TimeoutExpired as exc:
        raise LabError(f"timed out after {timeout}s: {Path(argv[0]).name} {' '.join(argv[1:])}") from exc
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise LabError(f"{Path(argv[0]).name} {' '.join(argv[1:])}: {detail[-1800:]}")
    return result.stdout.strip()


def wait_until(predicate, message, seconds=12, step=0.05):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        res = predicate()
        if res:
            return res
        time.sleep(step)
    raise LabError(message)


def report(code, title, detail):
    print(f"[PASS] {code} | {title} | {detail}", flush=True)


def canonical_items(items):
    return sorted(json.dumps(item, sort_keys=True) for item in items)


def host_snapshot(tools):
    nft_raw = checked([tools["nft"], "-j", "list", "ruleset"])
    return {
        "links": canonical_items(json.loads(checked([tools["ip"], "-j", "link", "show"]))),
        "rules4": canonical_items(json.loads(checked([tools["ip"], "-4", "-j", "rule", "show"]))),
        "rules6": canonical_items(json.loads(checked([tools["ip"], "-6", "-j", "rule", "show"]))),
        "routes4": canonical_items(
            json.loads(checked([tools["ip"], "-4", "-j", "route", "show", "table", "all"]))
        ),
        "routes6": canonical_items(
            json.loads(checked([tools["ip"], "-6", "-j", "route", "show", "table", "all"]))
        ),
        "nft": json.loads(nft_raw),
    }


def recv_exact(sock, length):
    chunks = []
    remaining = length
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise EOFError("unexpected EOF on netd IPC socket")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def ipc_call(socket_path, request, *, timeout=20.0):
    payload = json.dumps(request).encode("utf-8")
    frame = struct.pack(">I", len(payload)) + payload
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(socket_path))
        sock.sendall(frame)
        (size,) = struct.unpack(">I", recv_exact(sock, 4))
        if size == 0 or size > 16 * 1024 * 1024:
            raise LabError(f"unexpected netd IPC reply length: {size}")
        body = recv_exact(sock, size)
    return json.loads(body.decode("utf-8"))


def make_dataplane_spec(*, local_tun=False, profile_text=M2_PROFILE, selected_policy="Relay"):
    return {
        "profileText": profile_text,
        "appliedModules": [],
        "policyPathLists": {},
        "inlineRuleSets": [],
        "useGeoipCn": False,
        "outboundMode": "rule",
        "selectedPolicies": {"Proxy": selected_policy},
        "localTunEnabled": local_tun,
        "mixedPort": 6152,
        "socksPort": 6153,
        "controllerAddr": "127.0.0.1:19090",
        "controllerSecret": CONTROLLER_SECRET,
        "mitm": None,
        "profileRevision": 1,
        "configGeneration": 1,
    }


def make_gateway_config(
    *,
    enabled=True,
    managed_clients=None,
    bypass_destinations=None,
    dns_allowed_cidrs=None,
    webui_allowed_cidrs=None,
    failure_policy="fail_closed",
    fallback_dns=None,
    dns_probe_domain="health.m2.test",
):
    return {
        "enabled": enabled,
        "lanInterface": "lan0",
        "gatewayIp": net.GATEWAY,
        "upstreamRouterIp": net.LAN_ROUTER,
        "managedClients": managed_clients if managed_clients is not None else [f"{net.MANAGED1}/32", f"{net.MANAGED2}/32"],
        "bypassDestinations": bypass_destinations if bypass_destinations is not None else [f"{net.BYPASS_SVC}/32"],
        "dnsAllowedCidrs": dns_allowed_cidrs if dns_allowed_cidrs is not None else [f"{net.MANAGED1}/32", f"{net.MANAGED2}/32"],
        "dnsInternalPort": net.DNS_INTERNAL_PORT,
        "failurePolicy": failure_policy,
        "fallbackDns": fallback_dns,
        "dnsProbeDomain": dns_probe_domain,
        "watchdogIntervalMs": 500,
        "watchdogFailureThreshold": 3,
        "watchdogRecoveryThreshold": 3,
        "webuiPort": net.WEBUI_PORT,
        "webuiAllowedCidrs": webui_allowed_cidrs if webui_allowed_cidrs is not None else [f"{net.UNMANAGED}/32"],
    }


class Lab:
    def __init__(self, setup):
        self.tools = setup["tools"]
        self.workdir = Path(setup["workdir"])
        self.processes = []
        self.namespaces = {}
        self.netd_worker = None
        self.dns_fail_flag = self.workdir / "dns_fail.flag"

        os.chmod(self.workdir, 0o755)
        bin_dir = self.workdir / "bin"
        bin_dir.mkdir(mode=0o755, exist_ok=True)
        os.chmod(bin_dir, 0o755)
        self.server = str(bin_dir / "surge-server")
        self.sing_box = str(bin_dir / "sing-box")
        shutil.copyfile(setup["server"], self.server)
        shutil.copyfile(setup["sing_box"], self.sing_box)
        for p in (self.server, self.sing_box):
            os.chown(p, 0, 0)
            os.chmod(p, 0o755)

        # Stored inside gateway's private mount-ns tmpfs (/run/surge-etc, root:root 0755)
        # so every ancestor from `/` passes strict P1-10 root-owned non-writable verification.
        self.host_config = Path("/run/surge-etc/gateway-host.json")

        self.state_dir = self.workdir / "state"
        self.runtime_dir = self.workdir / "runtime"
        self.socket_path = self.runtime_dir / "netd.sock"

        self.netd_env = {
            **os.environ,
            "SURGE_NETD_SOCKET": str(self.socket_path),
            "SURGE_NETD_STATE_DIR": str(self.state_dir),
            "SURGE_NETD_RUNTIME_DIR": str(self.runtime_dir),
            "SURGE_KERNEL": self.sing_box,
            "SURGE_NETD_TRIAL_MIN_SECS": "3",
        }

    def spawn(self, name, argv, *, env=None):
        log = self.workdir / f"{name}.log"
        with log.open("wb") as stream:
            process = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=stream, stderr=stream, env=env
            )
        worker = (process, log)
        self.processes.append(worker)
        return worker

    @staticmethod
    def alive(worker):
        process, log = worker
        need(
            process.poll() is None,
            f"{log.name} exited ({process.returncode})\n{log.read_text(errors='replace')[-2400:]}",
        )
        return True

    def stop_worker(self, worker, *, kill=False):
        if worker is None:
            return
        proc, _ = worker
        if proc.poll() is not None:
            return proc.returncode
        proc.send_signal(signal.SIGKILL if kill else signal.SIGTERM)
        try:
            return proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            return proc.wait(timeout=5)

    def cleanup(self):
        for process, _ in reversed(self.processes):
            if process.poll() is None:
                process.terminate()
        for process, _ in reversed(self.processes):
            try:
                process.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    def add_namespace(self, name):
        worker = self.spawn(
            f"ns-{name}",
            [
                self.tools["unshare"],
                "--net",
                "--mount",
                "--propagation",
                "private",
                "--",
                self.tools["python3"],
                "-B",
                str(SCRIPT),
                "_hold",
            ],
        )
        pid = worker[0].pid
        root_net, _, root_mount = ns_ids(1)

        def ready():
            self.alive(worker)
            cnet, _, cmnt = ns_ids(pid)
            return cnet != root_net and cmnt != root_mount

        wait_until(ready, f"could not create {name} namespace")
        self.namespaces[name] = pid
        self.ip(name, "link", "set", "lo", "up")

    def argv(self, node, *command):
        if node is None:
            return list(command)
        entry = f"/proc/{self.namespaces[node]}/ns"
        return [
            self.tools["nsenter"],
            f"--net={entry}/net",
            f"--mount={entry}/mnt",
            "--",
            *command,
        ]

    def run(self, node, *command, **kwargs):
        return checked(self.argv(node, *command), **kwargs)

    def run_raw(self, node, *command, timeout=10, env=None):
        return subprocess.run(
            self.argv(node, *command), text=True, capture_output=True, timeout=timeout, env=env
        )

    def ip(self, node, *args):
        return self.run(node, self.tools["ip"], *args)

    def nft(self, node, *args, input=None):
        return self.run(node, self.tools["nft"], *args, input=input)

    def gw_cmd(self, *args, check=True, timeout=15, extra_env=None, include_test_host_cfg=True):
        cmd_args = [self.server, *map(str, args)]
        if include_test_host_cfg:
            cmd_args.extend(["--unsafe-test-host-config", str(self.host_config)])
        argv = self.argv("gateway", *cmd_args)
        env = self.netd_env if extra_env is None else {**self.netd_env, **extra_env}
        res = subprocess.run(argv, text=True, capture_output=True, timeout=timeout, env=env)
        if check and res.returncode:
            raise LabError(
                f"surge-server {' '.join(map(str, args))} failed ({res.returncode}): "
                f"{res.stderr.strip() or res.stdout.strip()}"
            )
        return res

    def netd_ipc(self, request, *, expect_error=False):
        # Connect to netd.sock (located on shared tmpfs /tmp workdir)
        reply = ipc_call(self.socket_path, request)
        if expect_error:
            need(
                reply.get("result") == "error",
                f"expected IPC error for {request.get('command')}, got {reply}",
            )
        else:
            need(
                reply.get("result") != "error",
                f"netd IPC {request.get('command')} failed: {reply}",
            )
        return reply

    def get_status(self):
        return self.netd_ipc({"command": "get_status"})["status"]

    def configure_node(self, name, interface, ipv4, ipv6=None):
        self.ip(name, "addr", "add", ipv4, "dev", interface)
        if ipv6:
            self.ip(name, "-6", "addr", "add", ipv6, "dev", interface, "nodad")
        self.ip(name, "link", "set", interface, "up")

    def topology(self):
        for node in ("router", "gateway", "managed1", "managed2", "unmanaged", "upstream"):
            self.add_namespace(node)

        # LAN bridge connecting router, gateway, managed1, managed2, unmanaged
        self.ip(None, "link", "add", "lan", "type", "bridge", "mcast_snooping", "0")
        self.ip(None, "link", "set", "lan", "up")
        for name, ip4, ip6 in (
            ("router", net.LAN_ROUTER, net.ROUTER6),
            ("gateway", net.GATEWAY, net.GATEWAY6),
            ("managed1", net.MANAGED1, net.MANAGED1_6),
            ("managed2", net.MANAGED2, None),
            ("unmanaged", net.UNMANAGED, None),
        ):
            self.ip(
                None,
                "link",
                "add",
                f"lan-{name}",
                "type",
                "veth",
                "peer",
                "name",
                "lan0",
                "netns",
                str(self.namespaces[name]),
            )
            self.ip(None, "link", "set", f"lan-{name}", "master", "lan", "up")
            self.configure_node(name, "lan0", f"{ip4}/24", f"{ip6}/64" if ip6 else None)

        # Approved LAN bypass service hosted on router's dummy interface (10.99.0.10/32)
        self.ip("router", "link", "add", "bypass0", "type", "dummy")
        self.configure_node("router", "bypass0", f"{net.BYPASS_SVC}/32")

        # WAN link between router and upstream
        self.ip(
            "router",
            "link",
            "add",
            "wan0",
            "type",
            "veth",
            "peer",
            "name",
            "wan0",
            "netns",
            str(self.namespaces["upstream"]),
        )
        self.configure_node("router", "wan0", f"{net.UPLINK_ROUTER}/24", f"{net.UPLINK_ROUTER6}/64")
        self.configure_node("upstream", "wan0", f"{net.PRIMARY}/24", f"{net.UPSTREAM6}/64")
        for address in (net.SOCKS, net.BACKUP, net.PRIMARY_DNS):
            self.ip("upstream", "addr", "add", f"{address}/24", "dev", "wan0")

        # Routes: managed1 & managed2 -> gateway; gateway & unmanaged -> router; router -> upstream
        for node, gw in (
            ("gateway", net.LAN_ROUTER),
            ("managed1", net.GATEWAY),
            ("managed2", net.GATEWAY),
            ("unmanaged", net.LAN_ROUTER),
        ):
            self.ip(node, "route", "add", "default", "via", gw, "dev", "lan0")
        self.ip("router", "route", "add", "default", "via", net.PRIMARY, "dev", "wan0")
        self.ip("upstream", "route", "add", "default", "via", net.UPLINK_ROUTER, "dev", "wan0")
        self.ip("upstream", "-6", "route", "add", "default", "via", net.UPLINK_ROUTER6, "dev", "wan0")
        self.ip("managed1", "-6", "route", "add", "default", "via", net.ROUTER6, "dev", "lan0")
        self.ip("gateway", "-6", "route", "add", "default", "via", net.ROUTER6, "dev", "lan0")

        # Configure router sysctls (IPv4 + IPv6 forwarding)
        self.run("router", self.tools["python3"], "-B", str(SCRIPT), "_sysctls", "router")
        # Gateway starts with STRICT pre-gateway sysctls: ip_forward=0, redirects=1, rp_filter=1!
        self.run("gateway", self.tools["python3"], "-B", str(SCRIPT), "_sysctls", "gateway_initial")
        # Mount isolated /sys and a root-owned 0755 tmpfs /run in gateway namespace
        self.run("gateway", self.tools["mount"], "-n", "-t", "sysfs", "sysfs", "/sys")
        self.run(
            "gateway",
            self.tools["mount"],
            "-n",
            "-t",
            "tmpfs",
            "-o",
            "mode=0755,uid=0,gid=0",
            "tmpfs",
            "/run",
        )
        self.run(
            "gateway",
            self.tools["python3"],
            "-B",
            "-c",
            "import os; os.makedirs('/run/surge-etc', mode=0o755, exist_ok=True); os.chown('/run/surge-etc', 0, 0); os.chmod('/run/surge-etc', 0o755)",
        )

        # Pre-existing host firewall table `table ip host_fw` on gateway (must remain 100% untouched!)
        self.nft(
            "gateway",
            "-f",
            "-",
            input=f"""table ip {HOST_FW_TABLE} {{
                counter host_fw_input_hits {{}}
                chain host_fw_input {{
                    type filter hook input priority 5; policy accept;
                    tcp dport 22 counter name host_fw_input_hits accept
                }}
                chain host_fw_forward {{
                    type filter hook forward priority 5; policy accept;
                }}
            }}""",
        )

        # Upstream packet observer `table ip m2_observe`
        self.install_upstream_observer()

        # Start fixture servers (upstream, gateway SSH/WebUI, gateway systemd-resolved stub, router bypass service)
        self.gw_stub_worker = None
        for role, node, extra in (
            ("upstream", "upstream", str(self.dns_fail_flag)),
            ("gateway", "gateway", None),
            ("router-bypass", "router", None),
        ):
            ready = self.workdir / f"fixture-{role}.ready"
            argv = [self.tools["python3"], "-B", str(FIXTURES), "serve", role, str(ready)]
            if extra is not None:
                argv.append(extra)
            worker = self.spawn(f"fixture-{role}", self.argv(node, *argv))
            wait_until(lambda w=worker, r=ready: self.alive(w) and r.exists(), f"{role} fixture did not start")
        self.start_gw_stub()

        # Start real sing-box 1.14.7 SOCKS5 server on upstream (198.18.0.3:1080)
        socks_cfg = self.workdir / "upstream-socks.json"
        socks_cfg.write_text(
            json.dumps(
                {
                    "log": {"level": "info"},
                    "inbounds": [
                        {"type": "socks", "listen": net.SOCKS, "listen_port": net.SOCKS_PORT}
                    ],
                    "outbounds": [
                        {"type": "direct", "tag": "egress", "inet4_bind_address": net.SOCKS}
                    ],
                    "route": {
                        "default_domain_resolver": "local",
                        "rules": [
                            {
                                "ip_cidr": [f"{net.PRIMARY}/32", f"{net.PRIMARY_DNS}/32"],
                                "action": "route",
                                "outbound": "egress",
                            },
                            {"action": "reject"},
                        ],
                    },
                    "dns": {"servers": [{"type": "local", "tag": "local"}]},
                }
            ),
            encoding="utf-8",
        )
        self.run("upstream", self.sing_box, "check", "-c", str(socks_cfg))
        socks_worker = self.spawn(
            "upstream-socks", self.argv("upstream", self.sing_box, "run", "-c", str(socks_cfg))
        )
        code = f"import socket; socket.create_connection(({net.SOCKS!r}, {net.SOCKS_PORT}), 0.2).close()"

        def socks_ready():
            self.alive(socks_worker)
            return self.run_raw("gateway", self.tools["python3"], "-B", "-c", code).returncode == 0

        wait_until(socks_ready, "upstream sing-box SOCKS5 did not become ready")

    def start_gw_stub(self):
        ready = self.workdir / f"fixture-gw-stub-{time.monotonic_ns()}.ready"
        worker = self.spawn(
            "fixture-gateway-stub",
            self.argv("gateway", self.tools["python3"], "-B", str(FIXTURES), "serve", "gateway-stub", str(ready)),
        )
        wait_until(lambda: self.alive(worker) and ready.exists(), "gateway-stub fixture did not start")
        self.gw_stub_worker = worker

    def install_upstream_observer(self):
        counters = []
        rules = []
        for label, src_ip in (
            ("managed1", net.MANAGED1),
            ("managed2", net.MANAGED2),
        ):
            for suffix, match in (
                ("total", ""),
                ("tcp", f"tcp dport {net.ECHO_PORT} "),
                ("udp", f"udp dport {net.ECHO_PORT} "),
                ("dns_tcp", "tcp dport 53 "),
                ("dns_udp", "udp dport 53 "),
            ):
                cname = f"{label}_{suffix}"
                counters.append(f"counter {cname} {{}}")
                rules.append(f"ip saddr {src_ip} {match}counter name {cname}")

        # Track gateway SNAT leaks toward PRIMARY (echo/53) and BACKUP (53) separately from
        # sing-box's own dns-local queries to PRIMARY_DNS (198.18.0.5:53).
        for cname, match in (
            ("snat_tcp", f"ip saddr {net.GATEWAY} ip daddr {net.PRIMARY} tcp dport {net.ECHO_PORT}"),
            ("snat_udp", f"ip saddr {net.GATEWAY} ip daddr {net.PRIMARY} udp dport {net.ECHO_PORT}"),
            ("snat_backup_dns_tcp", f"ip saddr {net.GATEWAY} ip daddr {net.BACKUP} tcp dport 53"),
            ("snat_backup_dns_udp", f"ip saddr {net.GATEWAY} ip daddr {net.BACKUP} udp dport 53"),
            ("snat_primary_dns_tcp", f"ip saddr {net.GATEWAY} ip daddr {net.PRIMARY} tcp dport 53"),
            ("snat_primary_dns_udp", f"ip saddr {net.GATEWAY} ip daddr {net.PRIMARY} udp dport 53"),
            ("snat_ext_dns_udp", f"ip saddr {net.GATEWAY} ip daddr 8.8.8.8 udp dport 53"),
            ("snat_ext_dns_tcp", f"ip saddr {net.GATEWAY} ip daddr 8.8.8.8 tcp dport 53"),
            ("managed1_ext_dns_udp", f"ip saddr {net.MANAGED1} ip daddr 8.8.8.8 udp dport 53"),
            ("managed2_ext_dns_udp", f"ip saddr {net.MANAGED2} ip daddr 8.8.8.8 udp dport 53"),
        ):
            counters.append(f"counter {cname} {{}}")
            rules.append(f"{match} counter name {cname}")

        self.nft(
            "upstream",
            "-f",
            "-",
            input=f"""table ip {UPSTREAM_TABLE} {{
                {chr(10).join(counters)}
                chain observed_input {{
                    type filter hook input priority filter; policy accept;
                    {chr(10).join(rules)}
                }}
                chain observed_prerouting {{
                    type filter hook prerouting priority -50; policy accept;
                    ip saddr {net.MANAGED1} ip daddr 8.8.8.8 udp dport 53 counter name managed1_ext_dns_udp
                    ip saddr {net.MANAGED2} ip daddr 8.8.8.8 udp dport 53 counter name managed2_ext_dns_udp
                    ip saddr {net.GATEWAY} ip daddr 8.8.8.8 udp dport 53 counter name snat_ext_dns_udp
                    ip saddr {net.GATEWAY} ip daddr 8.8.8.8 tcp dport 53 counter name snat_ext_dns_tcp
                }}
            }}""",
        )

    def packet_counts(self, node, table):
        out = self.nft(node, "-j", "list", "table", "ip", table)
        entries = json.loads(out)["nftables"]
        return {e["counter"]["name"]: e["counter"]["packets"] for e in entries if "counter" in e}

    def packet_delta(self, node, table, before):
        after = self.packet_counts(node, table)
        return {name: after[name] - count for name, count in before.items()}

    def host_fw_structure(self):
        doc = json.loads(self.nft("gateway", "-j", "list", "table", "ip", HOST_FW_TABLE))
        # Strip dynamic counter packet/byte numbers & handles so we compare exact table/chain/rule structure
        cleaned = []
        for entry in doc["nftables"]:
            if "metainfo" in entry:
                continue
            item = json.loads(json.dumps(entry))
            for key in ("counter", "chain", "rule", "table"):
                if key in item:
                    item[key].pop("handle", None)
                    item[key].pop("packets", None)
                    item[key].pop("bytes", None)
            cleaned.append(item)
        return cleaned

    def probe(self, node, proto, address, expected, *, port=None, domain="exit.m2.test", send_only=False):
        action = "send" if send_only else "probe"
        argv = [
            self.tools["python3"],
            "-B",
            str(FIXTURES),
            action,
            proto,
            address,
            str(port) if port is not None else "-",
            domain,
        ]
        res = self.run_raw(node, *argv, timeout=5)
        actual = res.stdout.strip()
        desc = f"{node} {proto} -> {address}:{port or 'default'} expected {expected or 'blocked'}"
        if expected is None:
            need(res.returncode == 3, f"{desc}, got rc={res.returncode} out={actual!r} err={res.stderr.strip()!r}")
        else:
            need(
                res.returncode == 0 and actual == expected,
                f"{desc}, got rc={res.returncode} out={actual!r} err={res.stderr.strip()!r}",
            )
        return actual

    def start_netd(self, name="netd", *, extra_env=None):
        env = self.netd_env if extra_env is None else {**self.netd_env, **extra_env}
        self.netd_worker = self.spawn(
            name,
            self.argv(
                "gateway",
                self.server,
                "netd",
                "--unsafe-test-host-config",
                str(self.host_config),
            ),
            env=env,
        )

        def ready():
            self.alive(self.netd_worker)
            if not self.socket_path.exists():
                return False
            try:
                reply = ipc_call(self.socket_path, {"command": "get_status"}, timeout=2.0)
                return reply.get("result") == "status"
            except OSError:
                return False

        wait_until(ready, f"{name} IPC socket did not become ready", seconds=12)

    def wait_phase(self, expected_phase, seconds=12):
        def check():
            self.alive(self.netd_worker)
            st = self.get_status()
            return st if st.get("phase") == expected_phase else None

        return wait_until(
            check,
            f"gateway did not reach phase={expected_phase} (last={self.get_status().get('phase')})",
            seconds=seconds,
            step=0.15,
        )

    def clash_connections(self):
        code = f"""
import json, urllib.request
req = urllib.request.Request(
    'http://127.0.0.1:19090/connections',
    headers={{'Authorization': 'Bearer {CONTROLLER_SECRET}'}}
)
with urllib.request.urlopen(req, timeout=2) as r:
    print(r.read().decode())
"""
        raw = self.run("gateway", self.tools["python3"], "-B", "-c", code)
        return json.loads(raw)

    def read_gateway_sysctl(self, key):
        path = "/proc/sys/" + key.replace(".", "/")
        return int(self.run("gateway", self.tools["python3"], "-B", "-c", f"print(open({path!r}).read().strip())"))

    def assert_zero_upstream_leaks(self, before, label, *, include_snat=True):
        deltas = self.packet_delta("upstream", UPSTREAM_TABLE, before)
        check_keys = [k for k in deltas if k.startswith(("managed1_", "managed2_"))]
        if include_snat:
            check_keys.extend([k for k in deltas if k.startswith("snat_")])
        leaks = {k: deltas[k] for k in check_keys if deltas[k] != 0}
        need(not leaks, f"{label}: upstream observed leaked packets: {leaks}")
        return deltas

    def scenarios(self):
        self.topology()
        baseline_host_fw = self.host_fw_structure()

        # =====================================================================
        # M2-01: Host firewall / SSH / systemd-resolved coexistence + port 53 conflict preflight
        # =====================================================================
        self.probe("unmanaged", "ssh", net.GATEWAY, "SSH-2.0-m2-mock-sshd")
        self.probe("managed1", "ssh", net.GATEWAY, "SSH-2.0-m2-mock-sshd")
        self.probe("gateway", "dns-udp", net.STUB, f"127.0.0.1 {net.STUB}")
        self.probe("gateway", "dns-tcp", net.STUB, f"127.0.0.1 {net.STUB}")

        # P1-10 negative checks: /tmp world-writable ancestor MUST be rejected, and env-var override
        # SURGE_GATEWAY_HOST_CONFIG must NOT bypass the default /etc/surge-server path.
        bad_tmp_cfg = self.workdir / "tmp-evil-host.json"
        res_tmp = self.gw_cmd(
            "gateway",
            "setup",
            "--iface",
            "lan0",
            "--unsafe-test-host-config",
            str(bad_tmp_cfg),
            check=False,
            include_test_host_cfg=False,
        )
        need(
            res_tmp.returncode != 0 and not bad_tmp_cfg.exists(),
            f"P1-10: world-writable /tmp ancestor must be rejected: rc={res_tmp.returncode} err={res_tmp.stderr}",
        )

        # Setup gateway-host.json via real CLI in root-owned 0755 /run/surge-etc
        self.gw_cmd("gateway", "setup", "--iface", "lan0")
        need(
            self.run_raw("gateway", self.tools["python3"], "-B", "-c", f"import os, sys; sys.exit(0 if os.path.isfile({str(self.host_config)!r}) else 1)").returncode == 0,
            "gateway setup did not write gateway-host.json",
        )

        # Start netd briefly (gateway still disabled) to test PreflightGateway port 53 logic
        self.start_netd("netd-preflight")
        cand = make_gateway_config(enabled=True)
        pf_ok = self.netd_ipc({"command": "preflight_gateway", "candidate": cand})["report"]
        p53_item = next(c for c in pf_ok["checks"] if c["id"] == "port53")
        need(
            p53_item["status"] == "pass",
            f"systemd-resolved loopback 127.0.0.53:53 falsely flagged as conflict: {p53_item}",
        )

        # Negative test 1: inject <gateway_ip>:53 listener alongside 127.0.0.53:53 -> must FAIL preflight
        c_ready2 = self.workdir / "conflict-gw.ready"
        conflict_gw = self.spawn(
            "conflict-gw-53",
            self.argv(
                "gateway", self.tools["python3"], "-B", str(FIXTURES), "serve", "port53-conflict", str(c_ready2), net.GATEWAY
            ),
        )
        wait_until(lambda: self.alive(conflict_gw) and c_ready2.exists(), "gateway:53 conflict fixture failed")
        pf_bad2 = self.netd_ipc({"command": "preflight_gateway", "candidate": cand})["report"]
        p53_bad2 = next(c for c in pf_bad2["checks"] if c["id"] == "port53")
        need(not pf_bad2["ok"] and p53_bad2["status"] == "fail", f"{net.GATEWAY}:53 conflict not detected: {pf_bad2}")
        self.stop_worker(conflict_gw)

        # Negative test 2: pause loopback stub briefly, inject 0.0.0.0:53 listener -> must FAIL preflight, then restore stub
        self.stop_worker(self.gw_stub_worker)
        self.gw_stub_worker = None
        c_ready = self.workdir / "conflict-wildcard.ready"
        conflict_w = self.spawn(
            "conflict-0.0.0.0-53",
            self.argv(
                "gateway", self.tools["python3"], "-B", str(FIXTURES), "serve", "port53-conflict", str(c_ready), "0.0.0.0"
            ),
        )
        wait_until(lambda: self.alive(conflict_w) and c_ready.exists(), "wildcard 53 conflict fixture failed")
        pf_bad1 = self.netd_ipc({"command": "preflight_gateway", "candidate": cand})["report"]
        p53_bad1 = next(c for c in pf_bad1["checks"] if c["id"] == "port53")
        need(not pf_bad1["ok"] and p53_bad1["status"] == "fail", f"0.0.0.0:53 conflict not detected: {pf_bad1}")
        self.stop_worker(conflict_w)
        self.start_gw_stub()

        # Stop preflight netd before M2-02 boot-order test
        self.stop_worker(self.netd_worker)
        self.netd_worker = None
        need(self.host_fw_structure() == baseline_host_fw, "host_fw altered during M2-01")
        report(
            "M2-01",
            "host_fw/SSH/systemd-resolved coexistence & port 53 preflight",
            "127.0.0.53:53 allowed; 0.0.0.0:53 and gateway:53 conflicts rejected; host_fw & SSH intact",
        )

        # =====================================================================
        # M2-02: Protect-before-forward startup zero-leak sequence
        # =====================================================================
        # Persist confirmed gateway config (enabled=True) BEFORE boot hooks run, mirroring reboot startup.
        self.state_dir.mkdir(mode=0o700, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        confirmed_path = self.state_dir / "confirmed_config.json"
        confirmed_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "gateway": cand,
                    "explicitProxy": {
                        "lanEnabled": True,
                        "listenInterface": "lan0",
                        "listenIp": net.GATEWAY,
                        "httpPort": net.EXPLICIT_HTTP_PORT,
                        "socksPort": net.EXPLICIT_SOCKS_PORT,
                        "allowedCidrs": [f"{net.MANAGED1}/32"],
                    },
                    "localTunEnabled": False,
                    "ipv6ConfirmedIpv4Only": False,
                    "networkRevision": 1,
                    "epoch": 1,
                    "fallbackHistory": [],
                }
            ),
            encoding="utf-8",
        )
        os.chmod(confirmed_path, 0o600)

        # Verify netd-sysctl apply REFUSES to enable ip_forward=1 BEFORE netd-protect runs!
        need(self.read_gateway_sysctl("net.ipv4.ip_forward") == 0, "expected initial ip_forward=0")
        early_sysctl = self.gw_cmd("netd-sysctl", "apply", check=False)
        need(
            early_sysctl.returncode != 0 and self.read_gateway_sysctl("net.ipv4.ip_forward") == 0,
            "netd-sysctl apply unexpectedly succeeded before netd-protect!",
        )

        # Start continuous UDP blasters from BOTH managed1 and managed2 BEFORE protection + ip_forward=1
        stop_blast = self.workdir / "stop_blast"
        blasters = []
        for node in ("managed1", "managed2"):
            blasters.append(
                self.spawn(
                    f"blast-{node}",
                    self.argv(
                        node,
                        self.tools["python3"],
                        "-B",
                        str(FIXTURES),
                        "blast",
                        str(stop_blast),
                        f"{net.PRIMARY}:{net.ECHO_PORT}",
                        f"{net.GATEWAY}:53",
                        f"{net.BACKUP}:53",
                    ),
                )
            )
        time.sleep(0.15)
        up_before_boot = self.packet_counts("upstream", UPSTREAM_TABLE)

        # Step 1: netd-protect installs table ip surge_gateway (fail_closed) + table 20532 unreachable
        self.gw_cmd("netd-protect")
        need(self.read_gateway_sysctl("net.ipv4.ip_forward") == 0, "netd-protect unexpectedly altered ip_forward")
        # Step 2: netd-sysctl apply sets redirects=0, rp_filter=2, and FINALLY ip_forward=1
        self.gw_cmd("netd-sysctl", "apply")
        need(self.read_gateway_sysctl("net.ipv4.ip_forward") == 1, "netd-sysctl apply did not enable ip_forward=1")
        need(self.read_gateway_sysctl("net.ipv4.conf.all.send_redirects") == 0, "all.send_redirects != 0")
        need(self.read_gateway_sysctl("net.ipv4.conf.lan0.send_redirects") == 0, "lan0.send_redirects != 0")
        need(self.read_gateway_sysctl("net.ipv4.conf.all.rp_filter") in (0, 2), "all.rp_filter not loose/disabled")

        # Keep blasting with ip_forward=1 while sing-box is NOT started yet!
        time.sleep(0.5)
        stop_blast.touch()
        for b in blasters:
            self.stop_worker(b)

        self.assert_zero_upstream_leaks(up_before_boot, "M2-02 boot-order")
        gw_counts = self.packet_counts("gateway", SURGE_TABLE)
        need(
            gw_counts["deny_forward_udp"] > 0 and gw_counts["deny_dns_input"] > 0,
            f"M2-02 expected fail_closed drops on gateway: {gw_counts}",
        )
        report(
            "M2-02",
            "protect-before-forward startup zero-leak",
            f"refused pre-protect sysctl; upstream leak deltas=0; gateway deny_forward_udp={gw_counts['deny_forward_udp']}, deny_dns_input={gw_counts['deny_dns_input']}",
        )

        # =====================================================================
        # M2-03: Dual managed clients real sourceIP, unmanaged direct, bypass, 3 ACL sets
        # =====================================================================
        self.start_netd("netd-main")
        applied = self.netd_ipc({"command": "apply_data_plane", "spec": make_dataplane_spec()})
        need(
            applied.get("result") == "data_plane_applied"
            and applied.get("internal_fetch", {}).get("port") == 6154,
            f"unexpected apply_data_plane reply: {applied}",
        )
        st = self.wait_phase("proxy_active", seconds=12)
        need(st["ipv4GatewayState"] == "proxy_active", f"unexpected ipv4GatewayState: {st}")

        # Hold active TCP connections from BOTH managed1 and managed2 simultaneously and verify Clash /connections sourceIP!
        h1_ready, h1_cmd, h1_res = (self.workdir / f"m1.{x}" for x in ("ready", "cmd", "res"))
        h2_ready, h2_cmd, h2_res = (self.workdir / f"m2.{x}" for x in ("ready", "cmd", "res"))
        w1 = self.spawn(
            "hold-m1",
            self.argv(
                "managed1", self.tools["python3"], "-B", str(FIXTURES), "hold_tcp",
                net.PRIMARY, str(net.ECHO_PORT), str(h1_ready), str(h1_cmd), str(h1_res),
            ),
        )
        w2 = self.spawn(
            "hold-m2",
            self.argv(
                "managed2", self.tools["python3"], "-B", str(FIXTURES), "hold_tcp",
                net.PRIMARY, str(net.ECHO_PORT), str(h2_ready), str(h2_cmd), str(h2_res),
            ),
        )
        wait_until(lambda: self.alive(w1) and h1_ready.exists(), "managed1 persistent TCP failed")
        wait_until(lambda: self.alive(w2) and h2_ready.exists(), "managed2 persistent TCP failed")
        need(h1_ready.read_text().startswith(f"{net.SOCKS} "), f"managed1 did not egress via SOCKS: {h1_ready.read_text()}")
        need(h2_ready.read_text().startswith(f"{net.SOCKS} "), f"managed2 did not egress via SOCKS: {h2_ready.read_text()}")

        conns = self.clash_connections()
        src_ips = {c.get("metadata", {}).get("sourceIP") for c in conns.get("connections", [])}
        need(
            net.MANAGED1 in src_ips and net.MANAGED2 in src_ips,
            f"Clash /connections missing real client sourceIPs ({net.MANAGED1}, {net.MANAGED2}): got {src_ips}",
        )
        h1_cmd.write_text("close")
        h2_cmd.write_text("close")
        self.stop_worker(w1)
        self.stop_worker(w2)

        # Verify TCP/UDP/DNS(UDP+TCP) for BOTH managed1 & managed2
        for node in ("managed1", "managed2"):
            self.probe(node, "tcp", net.PRIMARY, net.SOCKS)
            self.probe(node, "udp", net.PRIMARY, net.SOCKS)
            self.probe(node, "dns-udp", net.GATEWAY, f"{net.GATEWAY} {net.PRIMARY_DNS}")
            self.probe(node, "dns-tcp", net.GATEWAY, f"{net.GATEWAY} {net.PRIMARY_DNS}")

        # Unmanaged stays direct via router
        self.probe("unmanaged", "tcp", net.PRIMARY, net.UNMANAGED)
        self.probe("unmanaged", "udp", net.PRIMARY, net.UNMANAGED)
        self.probe("unmanaged", "dns-udp", net.BACKUP, f"{net.UNMANAGED} {net.BACKUP}")
        self.probe("unmanaged", "dns-tcp", net.BACKUP, f"{net.UNMANAGED} {net.BACKUP}")

        # Approved LAN bypass service preserves real managed1 source IP without entering TUN/SOCKS
        self.probe("managed1", "tcp", net.BYPASS_SVC, net.MANAGED1)
        self.probe("managed1", "udp", net.BYPASS_SVC, net.MANAGED1)

        # Three independent ACL sets:
        # 1. Explicit proxy (@explicit_proxy_allowed = [managed1]): managed1 allowed, managed2 denied
        self.probe("managed1", "socks5-echo", f"{net.GATEWAY},{net.PRIMARY}", net.SOCKS, port=net.EXPLICIT_SOCKS_PORT)
        self.probe("managed2", "socks5-echo", f"{net.GATEWAY},{net.PRIMARY}", None, port=net.EXPLICIT_SOCKS_PORT)
        # 2. DNS (@dns_allowed = [managed1, managed2]): unmanaged denied on gateway:53; direct bypass to :1053 denied!
        self.probe("unmanaged", "dns-udp", net.GATEWAY, None)
        self.probe("managed1", "dns-udp", net.GATEWAY, None, port=net.DNS_INTERNAL_PORT)
        self.probe("managed1", "dns-tcp", net.GATEWAY, None, port=net.DNS_INTERNAL_PORT)
        # 3. WebUI (@webui_allowed = [unmanaged]): unmanaged allowed, managed2 denied
        self.probe("unmanaged", "webui", net.GATEWAY, "m2-webui")
        self.probe("managed2", "webui", net.GATEWAY, None)

        report(
            "M2-03",
            "dual managed sourceIP, unmanaged direct, bypass & 3 ACLs",
            f"Clash /connections observed {sorted(src_ips)}; TCP/UDP/DNS(UDP+TCP), bypass={net.BYPASS_SVC}, and explicit/DNS/WebUI ACLs verified",
        )

        # =====================================================================
        # M2-04: SIGKILL sing-box default fail_closed + controlled watchdog recovery
        # =====================================================================
        st = self.get_status()
        sb_pid = st["kernelPid"]
        need(isinstance(sb_pid, int) and sb_pid > 0, f"missing kernelPid: {st}")
        up_before_kill = self.packet_counts("upstream", UPSTREAM_TABLE)
        os.kill(sb_pid, signal.SIGKILL)

        # Immediately probe (including send-only UDP and direct 8.8.8.8:53)
        for node in ("managed1", "managed2"):
            for target_proto, target_ip in (
                ("udp", net.PRIMARY),
                ("dns-udp", net.GATEWAY),
                ("dns-udp", net.BACKUP),
                ("dns-udp", "8.8.8.8"),
            ):
                self.probe(node, target_proto, target_ip, "sent", send_only=True)
            for target_proto, target_ip in (
                ("tcp", net.PRIMARY),
                ("udp", net.PRIMARY),
                ("dns-udp", net.GATEWAY),
                ("dns-tcp", net.GATEWAY),
                ("dns-udp", net.BACKUP),
                ("dns-udp", "8.8.8.8"),
            ):
                self.probe(node, target_proto, target_ip, None)

        self.wait_phase("degraded_fail_closed", seconds=8)
        self.assert_zero_upstream_leaks(up_before_kill, "M2-04 SIGKILL sing-box")

        # Control paths remain reachable
        self.probe("unmanaged", "tcp", net.PRIMARY, net.UNMANAGED)
        self.probe("unmanaged", "ssh", net.GATEWAY, "SSH-2.0-m2-mock-sshd")
        self.probe("unmanaged", "webui", net.GATEWAY, "m2-webui")
        self.probe("gateway", "dns-udp", net.STUB, f"127.0.0.1 {net.STUB}")

        # Controlled restart -> must pass watchdog recovery threshold -> proxy_active
        self.netd_ipc({"command": "apply_data_plane", "spec": make_dataplane_spec()})
        st_rec = self.wait_phase("proxy_active", seconds=12)
        need(
            st_rec["watchdog"]["consecutiveSuccesses"] >= 3,
            f"expected recovery_threshold >= 3 successes: {st_rec['watchdog']}",
        )
        self.probe("managed1", "tcp", net.PRIMARY, net.SOCKS)
        self.probe("managed2", "udp", net.PRIMARY, net.SOCKS)
        report(
            "M2-04",
            "SIGKILL sing-box fail_closed & threshold recovery",
            "upstream leak deltas=0 (incl. 8.8.8.8:53 & gateway:53); control paths intact; recovered after 3 healthy ticks",
        )

        # =====================================================================
        # M2-05: Independent DNS fault detection & recovery
        # =====================================================================
        self.dns_fail_flag.touch()
        st_dns_fail = self.wait_phase("degraded_fail_closed", seconds=10)
        wd = st_dns_fail["watchdog"]
        need(
            wd["processAlive"] and wd["controllerOk"] and wd["socksProbeOk"] and not wd["dnsUdpProbeOk"],
            f"M2-05 expected DNS-only failure snapshot: {wd}",
        )
        up_before_dns = self.packet_counts("upstream", UPSTREAM_TABLE)
        self.probe("managed1", "dns-udp", net.GATEWAY, "sent", send_only=True)
        self.probe("managed1", "dns-udp", net.BACKUP, "sent", send_only=True)
        self.probe("managed1", "dns-udp", net.GATEWAY, None)
        self.probe("managed1", "dns-tcp", net.GATEWAY, None)
        self.probe("managed1", "dns-udp", net.BACKUP, None)
        self.assert_zero_upstream_leaks(up_before_dns, "M2-05 DNS degraded_fail_closed")

        self.dns_fail_flag.unlink()
        self.wait_phase("proxy_active", seconds=12)
        self.probe("managed1", "dns-udp", net.GATEWAY, f"{net.GATEWAY} {net.PRIMARY_DNS}")
        self.probe("managed2", "dns-tcp", net.GATEWAY, f"{net.GATEWAY} {net.PRIMARY_DNS}")
        report(
            "M2-05",
            "independent DNS failure detection & recovery",
            "SERVFAIL triggered DegradedFailClosed (upstream DNS delta=0) while sing-box stayed alive; auto-recovered to ProxyActive",
        )

        # =====================================================================
        # M2-06: Management client (surge-webd) abrupt disconnect / SIGKILL isolation
        # =====================================================================
        sub_ready = self.workdir / "sub.ready"
        sub_worker = self.spawn(
            "mock-webd-sub",
            [
                self.tools["python3"],
                "-B",
                "-c",
                f"""
import json, socket, struct, signal
from pathlib import Path
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect({str(self.socket_path)!r})
p = json.dumps({{"command": "subscribe_events"}}).encode()
s.sendall(struct.pack(">I", len(p)) + p)
sz = struct.unpack(">I", s.recv(4))[0]
reply = json.loads(s.recv(sz).decode())
assert reply.get("result") == "subscribed", reply
Path({str(sub_ready)!r}).touch()
signal.pause()
""",
            ],
        )
        wait_until(lambda: self.alive(sub_worker) and sub_ready.exists(), "mock webd subscriber failed")
        self.stop_worker(sub_worker, kill=True)
        time.sleep(0.2)
        self.alive(self.netd_worker)
        need(self.get_status()["phase"] == "proxy_active", "phase altered after mock webd SIGKILL")
        self.probe("managed1", "tcp", net.PRIMARY, net.SOCKS)
        self.probe("managed2", "udp", net.PRIMARY, net.SOCKS)
        self.probe("managed1", "dns-udp", net.GATEWAY, f"{net.GATEWAY} {net.PRIMARY_DNS}")
        report(
            "M2-06",
            "management client (webd) SIGKILL isolation",
            "abruptly killing subscribed IPC client left forwarding, watchdog, and ProxyActive completely unaffected",
        )

        # =====================================================================
        # M2-07: fail_open_direct preflight guard + established TCP RST & same-5-tuple UDP CTNETLINK switch
        # =====================================================================
        # Kill sing-box first to put gateway into DegradedFailClosed
        os.kill(self.get_status()["kernelPid"], signal.SIGKILL)
        self.wait_phase("degraded_fail_closed", seconds=8)

        # 1. Unreachable fallback DNS MUST be rejected and keep FailClosed
        self.netd_ipc(
            {
                "command": "set_fallback_override",
                "action": {"action": "activate_direct", "fallbackDns": net.UNREACHABLE_DNS},
            },
            expect_error=True,
        )
        need(
            self.get_status()["phase"] == "degraded_fail_closed",
            "unreachable fallback DNS did not stay degraded_fail_closed",
        )

        # 2. Valid fallback DNS activates DirectFallback and records startedAt
        self.netd_ipc(
            {
                "command": "set_fallback_override",
                "action": {"action": "activate_direct", "fallbackDns": net.BACKUP},
            }
        )
        st_fb = self.get_status()
        need(
            st_fb["phase"] == "direct_fallback"
            and st_fb["activeFallback"] is not None
            and bool(st_fb["activeFallback"].get("startedAt")),
            f"unexpected DirectFallback status: {st_fb}",
        )

        # Verify DirectFallback SNAT works (upstream sees gateway 192.0.2.2 and BACKUP DNS)
        up_fb_before = self.packet_counts("upstream", UPSTREAM_TABLE)
        self.probe("managed1", "tcp", net.PRIMARY, net.GATEWAY)
        self.probe("managed1", "udp", net.PRIMARY, net.GATEWAY)
        self.probe("managed1", "dns-udp", net.GATEWAY, f"{net.GATEWAY} {net.BACKUP}")
        self.probe("managed1", "dns-tcp", net.GATEWAY, f"{net.GATEWAY} {net.BACKUP}")
        up_fb_delta = self.packet_delta("upstream", UPSTREAM_TABLE, up_fb_before)
        need(
            up_fb_delta["snat_tcp"] > 0
            and up_fb_delta["snat_udp"] > 0
            and up_fb_delta["snat_backup_dns_udp"] > 0
            and up_fb_delta["snat_backup_dns_tcp"] > 0,
            f"DirectFallback SNAT not observed on upstream: {up_fb_delta}",
        )

        # 3. Establish LONG-LIVED TCP connection AND SAME-5-TUPLE UDP stream during DirectFallback!
        tcp_r, tcp_c, tcp_out = (self.workdir / f"m207-tcp.{x}" for x in ("ready", "cmd", "res"))
        udp_r, udp_c, udp_out = (self.workdir / f"m207-udp.{x}" for x in ("ready", "cmd", "res"))
        tcp_w = self.spawn(
            "m207-tcp",
            self.argv(
                "managed1", self.tools["python3"], "-B", str(FIXTURES), "hold_tcp",
                net.PRIMARY, str(net.ECHO_PORT), str(tcp_r), str(tcp_c), str(tcp_out),
            ),
        )
        udp_w = self.spawn(
            "m207-udp",
            self.argv(
                "managed1", self.tools["python3"], "-B", str(FIXTURES), "hold_udp",
                net.PRIMARY, str(net.ECHO_PORT), str(udp_r), str(udp_c), str(udp_out),
            ),
        )
        wait_until(lambda: self.alive(tcp_w) and tcp_r.exists(), "M2-07 long-lived TCP setup failed")
        wait_until(lambda: self.alive(udp_w) and udp_r.exists(), "M2-07 same-5-tuple UDP setup failed")
        need(tcp_r.read_text().startswith(f"{net.GATEWAY} "), f"M2-07 TCP not SNAT'd: {tcp_r.read_text()}")
        udp_before_parts = udp_r.read_text().split()
        udp_local_port = udp_before_parts[0]
        need(udp_before_parts[1] == net.GATEWAY, f"M2-07 UDP not SNAT'd: {udp_r.read_text()}")

        # Switch DirectFallback -> FailClosed (with CTNETLINK purge) and snapshot upstream SNAT counters!
        self.netd_ipc({"command": "set_fallback_override", "action": {"action": "restore_fail_closed"}})
        st_after_fb = self.get_status()
        need(
            st_after_fb["phase"] == "degraded_fail_closed"
            and st_after_fb["activeFallback"] is None
            and len(st_after_fb["fallbackHistory"]) >= 1
            and bool(st_after_fb["fallbackHistory"][-1].get("endedAt")),
            f"fallbackHistory not updated with endedAt: {st_after_fb}",
        )

        # Snapshot upstream SNAT counters right after switching out of DirectFallback!
        up_post_switch = self.packet_counts("upstream", UPSTREAM_TABLE)

        # Send on the ALREADY-ESTABLISHED TCP connection -> MUST receive immediate TCP RST with 0 SNAT leak!
        tcp_c.write_text("probe_rst")
        wait_until(lambda: tcp_out.exists(), "M2-07 TCP RST probe did not finish")
        tcp_result = tcp_out.read_text()
        need(tcp_result.startswith("RST:"), f"M2-07 expected immediate TCP RST on old DirectFallback TCP, got: {tcp_result}")
        self.stop_worker(tcp_w)
        gw_after_rst = self.packet_counts("gateway", SURGE_TABLE)
        need(
            gw_after_rst["killed_stale_direct_tcp"] > 0,
            f"M2-07 expected killed_stale_direct_tcp > 0: {gw_after_rst}",
        )

        # Restart sing-box -> recover to ProxyActive
        self.netd_ipc({"command": "apply_data_plane", "spec": make_dataplane_spec()})
        self.wait_phase("proxy_active", seconds=12)

        # Continue sending on the EXACT SAME UDP socket (identical 5-tuple!) -> MUST seamlessly enter SOCKS5 proxy with 0 SNAT!
        udp_c.write_text("probe_after")
        wait_until(lambda: udp_out.exists(), "M2-07 same-5-tuple UDP post-switch probe did not finish")
        udp_result = udp_out.read_text()
        self.stop_worker(udp_w)
        udp_after_parts = udp_result.split()
        need(
            len(udp_after_parts) >= 2
            and udp_after_parts[0] == udp_local_port
            and udp_after_parts[1] == net.SOCKS,
            f"M2-07 same-5-tuple UDP (port {udp_local_port}) did not switch seamlessly to SOCKS ({net.SOCKS}): got {udp_result!r}",
        )
        self.assert_zero_upstream_leaks(up_post_switch, "M2-07 post-DirectFallback switch")
        report(
            "M2-07",
            "fail_open_direct preflight & established TCP/UDP flow switch zero-leak",
            f"bad fallback DNS rejected; old TCP got {tcp_result.split(':')[0]} (killed_stale_direct_tcp={gw_after_rst['killed_stale_direct_tcp']}); same-5-tuple UDP:{udp_local_port} switched {net.GATEWAY}->{net.SOCKS} with SNAT delta=0",
        )

        # =====================================================================
        # M2-08: 3s high-risk trial confirm & automatic rollback (ProxyActive + FailClosed)
        #        + P1-2: ACL-only trial preserves activeEpoch and NEVER drops active TCP/UDP flows
        # =====================================================================
        # Part A: In ProxyActive -> unconfirmed lockout trial rolls back automatically after 3s
        #         while established managed TCP + same-5-tuple UDP flows stay 100% uninterrupted!
        epoch_before_acl = self.get_status()["activeEpoch"]
        acl_tcp_r, acl_tcp_c, acl_tcp_out = (self.workdir / f"m208-tcp.{x}" for x in ("ready", "cmd", "res"))
        acl_udp_r, acl_udp_c, acl_udp_out = (self.workdir / f"m208-udp.{x}" for x in ("ready", "cmd", "res"))
        acl_tcp_w = self.spawn(
            "m208-tcp",
            self.argv(
                "managed1", self.tools["python3"], "-B", str(FIXTURES), "hold_tcp",
                net.PRIMARY, str(net.ECHO_PORT), str(acl_tcp_r), str(acl_tcp_c), str(acl_tcp_out),
            ),
        )
        acl_udp_w = self.spawn(
            "m208-udp",
            self.argv(
                "managed1", self.tools["python3"], "-B", str(FIXTURES), "hold_udp",
                net.PRIMARY, str(net.ECHO_PORT), str(acl_udp_r), str(acl_udp_c), str(acl_udp_out),
            ),
        )
        wait_until(lambda: self.alive(acl_tcp_w) and acl_tcp_r.exists(), "M2-08 persistent TCP setup failed")
        wait_until(lambda: self.alive(acl_udp_w) and acl_udp_r.exists(), "M2-08 persistent UDP setup failed")
        need(acl_tcp_r.read_text().startswith(f"{net.SOCKS} "), f"M2-08 TCP not via SOCKS: {acl_tcp_r.read_text()}")
        acl_udp_port = acl_udp_r.read_text().split()[0]
        need(acl_udp_r.read_text().split()[1] == net.SOCKS, f"M2-08 UDP not via SOCKS: {acl_udp_r.read_text()}")

        up_trial_a = self.packet_counts("upstream", UPSTREAM_TABLE)
        t_start = self.netd_ipc(
            {
                "command": "begin_network_trial",
                "candidate": {
                    "webuiAllowedCidrs": ["192.0.2.250/32"],
                    "summary": "lockout test in ProxyActive",
                },
                "ttl_secs": 3,
            }
        )
        need(t_start["result"] == "trial_started", f"trial failed to start: {t_start}")
        need(
            self.get_status()["activeEpoch"] == epoch_before_acl,
            f"P1-2: ACL-only trial unexpectedly bumped activeEpoch ({epoch_before_acl} -> {self.get_status()['activeEpoch']})",
        )
        try:
            self.probe("unmanaged", "webui", net.GATEWAY, None)
        except LabError as exc:
            raise LabError(f"M2-08 Part A: {exc}\nstatus={self.get_status()}\nnft={self.nft('gateway', 'list', 'table', 'ip', SURGE_TABLE)}") from exc
        # Forwarding remains active during ACL trial
        self.probe("managed1", "tcp", net.PRIMARY, net.SOCKS)
        # Wait for independent netd timer to roll back
        wait_until(lambda: self.get_status()["pendingTrial"] is None, "ProxyActive trial did not auto-rollback", seconds=8)
        need(self.get_status()["phase"] == "proxy_active", "phase not preserved after ProxyActive trial rollback")
        need(
            self.get_status()["activeEpoch"] == epoch_before_acl,
            f"P1-2: ACL-only rollback unexpectedly bumped activeEpoch ({epoch_before_acl} -> {self.get_status()['activeEpoch']})",
        )
        # Verify the ALREADY-ESTABLISHED TCP & UDP connections survived both trial start and rollback!
        acl_tcp_c.write_text("probe_alive")
        acl_udp_c.write_text("probe_after")
        wait_until(lambda: acl_tcp_out.exists(), "M2-08 persistent TCP probe_alive did not finish")
        wait_until(lambda: acl_udp_out.exists(), "M2-08 persistent UDP probe_after did not finish")
        acl_tcp_res = acl_tcp_out.read_text()
        acl_udp_res = acl_udp_out.read_text()
        self.stop_worker(acl_tcp_w)
        self.stop_worker(acl_udp_w)
        need(
            acl_tcp_res.startswith(f"ALIVE:{net.SOCKS} "),
            f"P1-2: existing TCP connection was disrupted by ACL-only trial/rollback: {acl_tcp_res!r}",
        )
        need(
            acl_udp_res.split()[:2] == [acl_udp_port, net.SOCKS],
            f"P1-2: existing UDP connection was disrupted by ACL-only trial/rollback: {acl_udp_res!r}",
        )
        self.probe("unmanaged", "webui", net.GATEWAY, "m2-webui")
        self.probe("managed1", "tcp", net.PRIMARY, net.SOCKS)
        self.assert_zero_upstream_leaks(up_trial_a, "M2-08 ProxyActive rollback")

        # Part B: Timely confirm retains change permanently
        t_conf = self.netd_ipc(
            {
                "command": "begin_network_trial",
                "candidate": {
                    "webuiAllowedCidrs": [f"{net.UNMANAGED}/32", f"{net.MANAGED1}/32"],
                    "summary": "allow managed1 webui",
                },
                "ttl_secs": 3,
            }
        )
        tid = t_conf["trial"]["trialId"]
        self.probe("managed1", "webui", net.GATEWAY, "m2-webui")
        conf_res = self.netd_ipc({"command": "confirm_network_trial", "trial_id": tid})
        need(conf_res.get("confirmed") is True, f"trial confirm failed: {conf_res}")
        time.sleep(3.5)
        self.probe("managed1", "webui", net.GATEWAY, "m2-webui")
        # Restore webui_allowed back to unmanaged only via confirmed trial
        t_rest = self.netd_ipc(
            {
                "command": "begin_network_trial",
                "candidate": {"webuiAllowedCidrs": [f"{net.UNMANAGED}/32"]},
                "ttl_secs": 3,
            }
        )
        self.netd_ipc({"command": "confirm_network_trial", "trial_id": t_rest["trial"]["trialId"]})

        # Part C: In FailClosed -> unconfirmed trial rolls back AND preserves FailClosed with zero leak!
        self.netd_ipc({"command": "stop_data_plane", "reason": "admin_requested"})
        need(self.get_status()["phase"] == "stopped_fail_closed", "stop_data_plane did not enter stopped_fail_closed")
        up_trial_c = self.packet_counts("upstream", UPSTREAM_TABLE)
        self.netd_ipc(
            {
                "command": "begin_network_trial",
                "candidate": {
                    "webuiAllowedCidrs": ["192.0.2.250/32"],
                    "summary": "lockout test in FailClosed",
                },
                "ttl_secs": 3,
            }
        )
        try:
            self.probe("unmanaged", "webui", net.GATEWAY, None)
        except LabError as exc:
            raise LabError(f"M2-08 Part C: {exc}\nstatus={self.get_status()}\nnft={self.nft('gateway', 'list', 'table', 'ip', SURGE_TABLE)}") from exc
        self.probe("managed1", "udp", net.PRIMARY, "sent", send_only=True)
        self.probe("managed1", "tcp", net.PRIMARY, None)
        wait_until(lambda: self.get_status()["pendingTrial"] is None, "FailClosed trial did not auto-rollback", seconds=8)
        need(
            self.get_status()["phase"] == "stopped_fail_closed",
            f"FailClosed phase not preserved after rollback: {self.get_status()['phase']}",
        )
        self.probe("unmanaged", "webui", net.GATEWAY, "m2-webui")
        self.probe("managed1", "tcp", net.PRIMARY, None)
        self.assert_zero_upstream_leaks(up_trial_c, "M2-08 FailClosed rollback")

        # Restart data plane back to ProxyActive for M2-10 & M2-09
        self.netd_ipc({"command": "apply_data_plane", "spec": make_dataplane_spec()})
        self.wait_phase("proxy_active", seconds=12)
        report(
            "M2-08",
            "3s trial confirm & independent auto-rollback",
            "ProxyActive confirm + auto-rollback and FailClosed auto-rollback verified with zero leaks",
        )

        # =====================================================================
        # M2-10: IPv6 bypass detection & partial_takeover modeling
        # =====================================================================
        # Ensure gateway has active IPv4 & IPv6 neighbors for managed1 (MAC-correlated NDP check)
        managed1_mac = json.loads(self.ip("managed1", "-j", "link", "show", "dev", "lan0"))[0]["address"]
        self.ip("gateway", "-4", "neigh", "replace", net.MANAGED1, "lladdr", managed1_mac, "nud", "reachable", "dev", "lan0")
        self.ip("gateway", "-6", "neigh", "replace", net.MANAGED1_6, "lladdr", managed1_mac, "nud", "reachable", "dev", "lan0")

        st_v6 = self.get_status()
        need(
            st_v6["ipv6Coverage"] == "bypass_detected"
            and st_v6["takeoverStatus"] == "partial_takeover"
            and st_v6["ipv6Report"]["hasLanDefaultRoute"] is True
            and any(p["ipv4"] == net.MANAGED1 for p in st_v6["ipv6Report"]["bypassPeers"]),
            f"M2-10 expected bypass_detected + partial_takeover + managed1 peer: {st_v6['ipv6Report']}",
        )
        # Manual confirmation MUST NOT hide live IPv6 bypass!
        self.netd_ipc({"command": "set_ipv6_confirmation", "confirmed_ipv4_only": True})
        st_v6_still = self.get_status()
        need(
            st_v6_still["ipv6Coverage"] == "bypass_detected"
            and st_v6_still["takeoverStatus"] == "partial_takeover",
            f"M2-10 manual confirmation must not override live IPv6 bypass: {st_v6_still['ipv6Report']}",
        )

        # Remove IPv6 route, global address, and IPv6 neighbor on gateway, clear confirmation -> unverified + partial_takeover
        self.ip("gateway", "-6", "route", "del", "default", "via", net.ROUTER6, "dev", "lan0")
        self.ip("gateway", "-6", "addr", "del", f"{net.GATEWAY6}/64", "dev", "lan0")
        self.ip("gateway", "-6", "neigh", "flush", "dev", "lan0")
        self.netd_ipc({"command": "set_ipv6_confirmation", "confirmed_ipv4_only": False})
        st_unv = self.get_status()
        need(
            st_unv["ipv6Coverage"] == "unverified" and st_unv["takeoverStatus"] == "partial_takeover",
            f"M2-10 expected unverified + partial_takeover after removing IPv6: {st_unv['ipv6Report']}",
        )

        # Admin explicitly confirms IPv4-only -> ipv4_only_confirmed + ipv4_only_protected
        self.netd_ipc({"command": "set_ipv6_confirmation", "confirmed_ipv4_only": True})
        st_conf = self.get_status()
        need(
            st_conf["ipv6Coverage"] == "ipv4_only_confirmed"
            and st_conf["takeoverStatus"] == "ipv4_only_protected",
            f"M2-10 expected ipv4_only_confirmed + ipv4_only_protected: {st_conf['ipv6Report']}",
        )
        report(
            "M2-10",
            "IPv6 bypass detection & partial_takeover status",
            "bypass_detected(MAC-NDP+route) -> unverified(partial_takeover) -> ipv4_only_confirmed(ipv4_only_protected)",
        )

        # =====================================================================
        # M2-12 (P0-2): Blackhole default proxy node MUST NOT trigger watchdog degradation
        #               or fail_open_direct leak (probe domain is pinned to dns-local)
        # =====================================================================
        fail_open_cfg = make_gateway_config(
            enabled=True,
            failure_policy="fail_open_direct",
            fallback_dns=net.BACKUP,
            dns_probe_domain=None,
        )
        t_m212 = self.netd_ipc(
            {
                "command": "begin_network_trial",
                "candidate": {"gateway": fail_open_cfg, "summary": "M2-12 fail_open_direct + default probe"},
                "ttl_secs": 15,
            }
        )
        self.netd_ipc({"command": "confirm_network_trial", "trial_id": t_m212["trial"]["trialId"]})
        self.netd_ipc(
            {
                "command": "apply_data_plane",
                "spec": make_dataplane_spec(
                    profile_text=M2_BLACKHOLE_PROFILE, selected_policy="Blackhole"
                ),
            }
        )
        self.wait_phase("proxy_active", seconds=12)
        up_before_blackhole = self.packet_counts("upstream", UPSTREAM_TABLE)
        # Hold across >4 watchdog intervals (500ms * 5 = 2.5s) while default Proxy is a dead blackhole
        time.sleep(2.6)
        st_bh = self.get_status()
        need(
            st_bh["phase"] == "proxy_active"
            and st_bh["ipv4GatewayState"] == "proxy_active"
            and st_bh["watchdog"]["consecutiveFailures"] == 0
            and st_bh["watchdog"]["dnsUdpProbeOk"]
            and st_bh["watchdog"]["dnsTcpProbeOk"],
            f"P0-2: blackhole default proxy erroneously degraded watchdog: {st_bh}",
        )
        self.assert_zero_upstream_leaks(up_before_blackhole, "M2-12 blackhole proxy watchdog")
        report(
            "M2-12",
            "blackhole proxy node decoupled from watchdog DNS health (P0-2)",
            "default watchdog probe stayed pinned to dns-local; phase remained proxy_active with 0 failures and 0 direct leaks",
        )

        # =====================================================================
        # M2-14 (P1-12): Automatic fail_open_direct trigger on dns-local fault
        #                + preflight guard staying fail_closed on unreachable fallbackDns
        # =====================================================================
        self.dns_fail_flag.touch()
        st_auto_fb = self.wait_phase("direct_fallback", seconds=10)
        need(
            st_auto_fb["activeFallback"] is not None
            and st_auto_fb["activeFallback"].get("manualOverride") is False,
            f"M2-14 expected automatic DirectFallback record: {st_auto_fb}",
        )
        self.probe("managed1", "tcp", net.PRIMARY, net.GATEWAY)
        self.probe("managed1", "dns-udp", net.GATEWAY, f"{net.GATEWAY} {net.BACKUP}")
        # Clear DNS fault -> auto-recovers back to ProxyActive
        self.dns_fail_flag.unlink()
        self.wait_phase("proxy_active", seconds=12)

        # Configure unreachable fallbackDns with fail_open_direct -> MUST stay degraded_fail_closed!
        bad_fb_cfg = make_gateway_config(
            enabled=True,
            failure_policy="fail_open_direct",
            fallback_dns=net.UNREACHABLE_DNS,
            dns_probe_domain=None,
        )
        t_bad_fb = self.netd_ipc(
            {
                "command": "begin_network_trial",
                "candidate": {"gateway": bad_fb_cfg, "summary": "M2-14 unreachable fallbackDns"},
                "ttl_secs": 15,
            }
        )
        self.netd_ipc({"command": "confirm_network_trial", "trial_id": t_bad_fb["trial"]["trialId"]})
        self.wait_phase("proxy_active", seconds=12)
        up_before_bad_fb = self.packet_counts("upstream", UPSTREAM_TABLE)
        self.dns_fail_flag.touch()
        self.wait_phase("degraded_fail_closed", seconds=10)
        self.probe("managed1", "tcp", net.PRIMARY, None)
        self.assert_zero_upstream_leaks(up_before_bad_fb, "M2-14 unreachable fallbackDns fail_closed")
        self.dns_fail_flag.unlink()

        # Restore normal M2_PROFILE & fail_closed config before M2-09
        t_restore_norm = self.netd_ipc(
            {
                "command": "begin_network_trial",
                "candidate": {"gateway": cand, "summary": "restore M2 baseline config"},
                "ttl_secs": 15,
            }
        )
        self.netd_ipc({"command": "confirm_network_trial", "trial_id": t_restore_norm["trial"]["trialId"]})
        self.netd_ipc({"command": "apply_data_plane", "spec": make_dataplane_spec()})
        self.wait_phase("proxy_active", seconds=12)
        report(
            "M2-14",
            "automatic fail_open_direct trigger & unreachable fallbackDns preflight guard",
            "dns-local fault auto-triggered DirectFallback with reachable fallbackDns, auto-recovered, and stayed degraded_fail_closed on unreachable fallbackDns",
        )

        # =====================================================================
        # M2-09: SIGKILL surge-netd -> PDEATHSIG kills sing-box, fail_closed preserved,
        #        restart recovers ProxyActive, gateway recover --disable cleans everything!
        # =====================================================================
        st_pre_crash = self.get_status()
        sb_pid_before = st_pre_crash["kernelPid"]
        up_before_netd_kill = self.packet_counts("upstream", UPSTREAM_TABLE)

        self.stop_worker(self.netd_worker, kill=True)
        self.netd_worker = None

        # Verify sing-box died promptly via PR_SET_PDEATHSIG(SIGKILL).
        # Note: inside our isolated PID namespace, this script IS PID 1, so orphaned dead children
        # reparented from SIGKILL'd surge-netd remain zombie entries in /proc until PID 1 reaps them.
        def singbox_dead():
            try:
                pid, _status = os.waitpid(sb_pid_before, os.WNOHANG)
                if pid == sb_pid_before:
                    return True
            except ChildProcessError:
                pass
            proc_stat = Path(f"/proc/{sb_pid_before}/status")
            if not proc_stat.exists():
                return True
            try:
                txt = proc_stat.read_text(errors="replace")
                return "State:\tZ" in txt or "State:\tX" in txt
            except OSError:
                return True

        wait_until(
            singbox_dead,
            f"sing-box pid {sb_pid_before} survived SIGKILL surge-netd!",
            seconds=4,
        )

        # Managed traffic stays blocked (0 upstream leaks!) even before netd-stop-guard runs
        self.probe("managed1", "udp", net.PRIMARY, "sent", send_only=True)
        self.probe("managed1", "tcp", net.PRIMARY, None)
        self.probe("managed2", "dns-udp", net.GATEWAY, None)
        self.assert_zero_upstream_leaks(up_before_netd_kill, "M2-09 SIGKILL surge-netd")

        # Run netd-stop-guard (mirrors systemd ExecStopPost) -> keeps FailClosed
        self.gw_cmd("netd-stop-guard")
        self.probe("managed1", "tcp", net.PRIMARY, None)
        self.assert_zero_upstream_leaks(up_before_netd_kill, "M2-09 post netd-stop-guard")

        # Restart surge-netd -> auto-resumes sing-box & watchdog restores ProxyActive!
        self.start_netd("netd-restarted")
        self.wait_phase("proxy_active", seconds=12)
        self.probe("managed1", "tcp", net.PRIMARY, net.SOCKS)
        self.probe("managed2", "udp", net.PRIMARY, net.SOCKS)

        # Run `gateway recover --disable` -> deletes ONLY surge_gateway, table 20532, rule 32751,
        # restores original sysctls (ip_forward=0, redirects=1, rp_filter=1), keeps host_fw intact!
        self.gw_cmd("gateway", "recover", "--disable")
        self.stop_worker(self.netd_worker)
        self.netd_worker = None

        # Verify table ip surge_gateway is gone
        nft_list = self.run_raw("gateway", self.tools["nft"], "list", "table", "ip", SURGE_TABLE)
        need(nft_list.returncode != 0, f"table ip {SURGE_TABLE} still exists after recover --disable")

        # Verify table 20532 and rule 32751 are gone
        rules4 = json.loads(self.ip("gateway", "-4", "-j", "rule", "show"))
        need(
            not any(r.get("priority") == GATEWAY_RULE_PRIO for r in rules4),
            f"rule {GATEWAY_RULE_PRIO} still present after recover --disable: {rules4}",
        )
        t20532 = self.run_raw("gateway", self.tools["ip"], "-4", "-j", "route", "show", "table", GATEWAY_TABLE_ID)
        need(
            t20532.returncode != 0 or t20532.stdout.strip() in ("", "[]"),
            f"table {GATEWAY_TABLE_ID} not empty after recover --disable: {t20532.stdout}",
        )

        # Verify original sysctls restored
        need(self.read_gateway_sysctl("net.ipv4.ip_forward") == 0, "ip_forward was not restored to 0")
        need(self.read_gateway_sysctl("net.ipv4.conf.all.send_redirects") == 1, "all.send_redirects not restored to 1")
        need(self.read_gateway_sysctl("net.ipv4.conf.lan0.send_redirects") == 1, "lan0.send_redirects not restored to 1")
        need(self.read_gateway_sysctl("net.ipv4.conf.all.rp_filter") == 1, "all.rp_filter not restored to 1")

        # Verify host_fw is 100% intact!
        need(self.host_fw_structure() == baseline_host_fw, "host_fw altered after recover --disable")
        report(
            "M2-09",
            "SIGKILL surge-netd, restart recovery & recover --disable cleanup",
            "PDEATHSIG killed sing-box with 0 leak; restart restored ProxyActive; recover --disable removed surge_gateway/20532/32751, restored original sysctls, and preserved host_fw",
        )

        # =====================================================================
        # M2-13 (P0-3): disabled -> enabled trial crash (SIGKILL surge-netd) MUST clean
        #               residual surge_gateway table & policy routing via BOTH netd-stop-guard
        #               AND direct NetdCore::init restart — never locking out management!
        # =====================================================================
        # Prepare host forwarding sysctls (as required by preflight_gateway before disabled -> enabled)
        self.run(
            "gateway",
            self.tools["python3"],
            "-B",
            "-c",
            """
from pathlib import Path
Path('/proc/sys/net/ipv4/ip_forward').write_text('1\\n')
for iface in ('all', 'lan0'):
    Path(f'/proc/sys/net/ipv4/conf/{iface}/send_redirects').write_text('0\\n')
    Path(f'/proc/sys/net/ipv4/conf/{iface}/accept_redirects').write_text('0\\n')
    Path(f'/proc/sys/net/ipv4/conf/{iface}/rp_filter').write_text('2\\n')
""",
        )
        self.start_netd("netd-m213-a")
        st_dis = self.get_status()
        need(
            st_dis["phase"] == "disabled" and not st_dis["config"]["enabled"],
            f"M2-13 expected disabled baseline after recover --disable: {st_dis}",
        )
        # Apply data plane first so disabled -> enabled trial can launch cleanly
        self.netd_ipc({"command": "apply_data_plane", "spec": make_dataplane_spec()})
        lockout_enable_cfg = make_gateway_config(
            enabled=True,
            webui_allowed_cidrs=["192.0.2.250/32"],
        )
        # Path 1: SIGKILL mid-trial -> netd-stop-guard cleans residual table/routes
        t_dis1 = self.netd_ipc(
            {
                "command": "begin_network_trial",
                "candidate": {"gateway": lockout_enable_cfg, "summary": "M2-13 crash path 1"},
                "ttl_secs": 15,
            }
        )
        need(t_dis1["result"] == "trial_started", f"M2-13 trial 1 failed: {t_dis1}")
        self.probe("unmanaged", "webui", net.GATEWAY, None)
        self.stop_worker(self.netd_worker, kill=True)
        self.netd_worker = None
        self.gw_cmd("netd-stop-guard")
        nft_post_guard = self.run_raw("gateway", self.tools["nft"], "list", "table", "ip", SURGE_TABLE)
        need(nft_post_guard.returncode != 0, "P0-3: netd-stop-guard left residual table ip surge_gateway")
        rules_post_guard = json.loads(self.ip("gateway", "-4", "-j", "rule", "show"))
        need(
            not any(r.get("priority") == GATEWAY_RULE_PRIO for r in rules_post_guard),
            f"P0-3: netd-stop-guard left residual rule {GATEWAY_RULE_PRIO}",
        )
        self.probe("unmanaged", "webui", net.GATEWAY, "m2-webui")
        self.probe("unmanaged", "ssh", net.GATEWAY, "SSH-2.0-m2-mock-sshd")

        # Path 2: SIGKILL mid-trial -> direct surge-netd restart (WITHOUT netd-stop-guard)
        #         must ALSO clean residual table/routes in NetdCore::init!
        self.start_netd("netd-m213-b")
        st_b0 = self.get_status()
        need(st_b0["phase"] == "disabled" and st_b0["pendingTrial"] is None, f"M2-13 unexpected state after restart 1: {st_b0}")
        t_dis2 = self.netd_ipc(
            {
                "command": "begin_network_trial",
                "candidate": {"gateway": lockout_enable_cfg, "summary": "M2-13 crash path 2"},
                "ttl_secs": 15,
            }
        )
        need(t_dis2["result"] == "trial_started", f"M2-13 trial 2 failed: {t_dis2}")
        self.probe("unmanaged", "webui", net.GATEWAY, None)
        self.stop_worker(self.netd_worker, kill=True)
        self.netd_worker = None

        # Restart surge-netd directly without running netd-stop-guard
        self.start_netd("netd-m213-c")
        st_c = self.get_status()
        need(
            st_c["phase"] == "disabled"
            and st_c["pendingTrial"] is None
            and not st_c["config"]["enabled"],
            f"P0-3: direct surge-netd restart did not recover disabled state: {st_c}",
        )
        nft_post_init = self.run_raw("gateway", self.tools["nft"], "list", "table", "ip", SURGE_TABLE)
        need(nft_post_init.returncode != 0, "P0-3: NetdCore::init left residual table ip surge_gateway")
        rules_post_init = json.loads(self.ip("gateway", "-4", "-j", "rule", "show"))
        need(
            not any(r.get("priority") == GATEWAY_RULE_PRIO for r in rules_post_init),
            f"P0-3: NetdCore::init left residual rule {GATEWAY_RULE_PRIO}",
        )
        self.probe("unmanaged", "webui", net.GATEWAY, "m2-webui")
        self.probe("unmanaged", "ssh", net.GATEWAY, "SSH-2.0-m2-mock-sshd")
        self.stop_worker(self.netd_worker)
        self.netd_worker = None
        need(self.host_fw_structure() == baseline_host_fw, "host_fw altered during M2-13")
        report(
            "M2-13",
            "disabled -> enabled trial SIGKILL cleanup (P0-3)",
            "both netd-stop-guard and direct NetdCore::init restart removed residual surge_gateway/20532/32751 and restored WebUI/SSH with zero lockout",
        )

        # ------------------------------------------------------------------
        # M2-15: Non-privileged UID / SO_PEERCRED RBAC permission boundary (P2-4)
        # ------------------------------------------------------------------
        try:
            ipc_grp = grp.getgrnam("nogroup")
        except KeyError:
            ipc_grp = next((g for g in grp.getgrall() if g.gr_gid > 0), None)
        need(ipc_grp is not None, "M2-15 requires a non-root system group in /etc/group")
        webd_uid = 10001
        stranger_uid = 10002
        outside_uid = 10003
        outside_gid = 10003

        self.start_netd(
            "netd-m215-peercred",
            extra_env={
                "SURGE_WEBD_UID": str(webd_uid),
                "SURGE_NETD_IPC_GROUP": ipc_grp.gr_name,
            },
        )

        def ipc_as_uid(uid, gid, request_obj):
            helper = (
                "import json, socket, struct, sys\n"
                "sock_path, raw_req = sys.argv[1], sys.argv[2]\n"
                "payload = raw_req.encode('utf-8')\n"
                "frame = struct.pack('>I', len(payload)) + payload\n"
                "with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:\n"
                "    s.settimeout(5.0)\n"
                "    s.connect(sock_path)\n"
                "    s.sendall(frame)\n"
                "    hdr = b''\n"
                "    while len(hdr) < 4:\n"
                "        c = s.recv(4 - len(hdr))\n"
                "        if not c:\n"
                "            raise EOFError('peer closed connection')\n"
                "        hdr += c\n"
                "    (n,) = struct.unpack('>I', hdr)\n"
                "    body = b''\n"
                "    while len(body) < n:\n"
                "        c = s.recv(n - len(body))\n"
                "        if not c:\n"
                "            raise EOFError('truncated reply')\n"
                "        body += c\n"
                "    print(body.decode('utf-8'))\n"
            )
            return subprocess.run(
                [
                    self.tools["python3"],
                    "-B",
                    "-c",
                    helper,
                    str(self.socket_path),
                    json.dumps(request_obj),
                ],
                text=True,
                capture_output=True,
                timeout=10,
                user=uid,
                group=gid,
            )

        # 1. `surge-web` UID (10001 in ipc group) CAN invoke normal APIs (`get_status`, `get_diagnostics`)
        web_status = ipc_as_uid(webd_uid, ipc_grp.gr_gid, {"command": "get_status"})
        need(
            web_status.returncode == 0 and json.loads(web_status.stdout).get("result") == "status",
            f"M2-15 webd UID failed get_status: rc={web_status.returncode} out={web_status.stdout!r} err={web_status.stderr!r}",
        )
        web_diag = ipc_as_uid(webd_uid, ipc_grp.gr_gid, {"command": "get_diagnostics"})
        need(
            web_diag.returncode == 0 and json.loads(web_diag.stdout).get("result") == "diagnostics",
            f"M2-15 webd UID failed get_diagnostics: rc={web_diag.returncode} out={web_diag.stdout!r} err={web_diag.stderr!r}",
        )

        # 2. `surge-web` UID MUST be rejected with `forbidden` for root-only commands
        for root_only in (
            {"command": "emergency_recover", "disable_gateway": True},
            {"command": "force_disable_gateway"},
        ):
            denied = ipc_as_uid(webd_uid, ipc_grp.gr_gid, root_only)
            need(
                denied.returncode == 0,
                f"M2-15 webd UID root-only {root_only['command']} should return JSON error: rc={denied.returncode} err={denied.stderr!r}",
            )
            reply = json.loads(denied.stdout)
            need(
                reply.get("result") == "error" and reply.get("code") == "forbidden",
                f"M2-15 webd UID was not forbidden for {root_only['command']}: {reply}",
            )

        # 3. Stranger UID in the SAME IPC group is rejected at SO_PEERCRED layer (immediate disconnect)
        stranger_same_grp = ipc_as_uid(stranger_uid, ipc_grp.gr_gid, {"command": "get_status"})
        need(
            stranger_same_grp.returncode != 0,
            f"M2-15 stranger UID (same group) must be rejected by SO_PEERCRED: out={stranger_same_grp.stdout!r}",
        )

        # 4. Stranger UID outside IPC group is rejected by socket/dir mode 0750/0660 (PermissionError)
        stranger_other_grp = ipc_as_uid(outside_uid, outside_gid, {"command": "get_status"})
        need(
            stranger_other_grp.returncode != 0 and "PermissionError" in stranger_other_grp.stderr,
            f"M2-15 outside UID must hit filesystem EACCES: rc={stranger_other_grp.returncode} err={stranger_other_grp.stderr!r}",
        )

        # 5. Root UID (0) CAN invoke `force_disable_gateway`
        root_ok = self.netd_ipc({"command": "force_disable_gateway"})
        need(
            root_ok.get("result") == "ok",
            f"M2-15 root force_disable_gateway failed: {root_ok}",
        )

        self.stop_worker(self.netd_worker)
        self.netd_worker = None
        need(self.host_fw_structure() == baseline_host_fw, "host_fw altered during M2-15")
        report(
            "M2-15",
            "SO_PEERCRED & IPC RBAC boundary (P2-4)",
            f"webd uid={webd_uid} allowed status/diagnostics & forbidden on emergency_recover/force_disable_gateway; stranger uid={stranger_uid} rejected by SO_PEERCRED; outside uid={outside_uid} denied by 0750/0660; root allowed",
        )


def worker(mode, args):
    child_guard()
    if mode == "_hold":
        signal.pause()
    elif mode == "_sysctls":
        def set_sysctl(name, value):
            (Path("/proc/sys/net") / name.replace(".", "/")).write_text(f"{value}\n", encoding="ascii")

        profile = args[0]
        if profile == "router":
            set_sysctl("ipv4.ip_forward", 1)
            set_sysctl("ipv6.conf.all.forwarding", 1)
            for iface in ("all", "default", "lan0", "wan0"):
                for param in ("send_redirects", "accept_redirects", "rp_filter"):
                    p = Path(f"/proc/sys/net/ipv4/conf/{iface}/{param}")
                    if p.exists():
                        p.write_text("0\n", encoding="ascii")
        elif profile == "gateway_initial":
            # Deliberately start gateway with strict non-forwarding defaults to verify
            # protect-before-forward apply AND exact original sysctl restoration!
            set_sysctl("ipv4.ip_forward", 0)
            set_sysctl("ipv6.conf.all.forwarding", 0)
            for iface in ("all", "default", "lan0"):
                for param in ("send_redirects", "accept_redirects", "rp_filter"):
                    set_sysctl(f"ipv4.conf.{iface}.{param}", 1)
        else:
            raise LabError(f"unknown sysctl profile {profile}")
    else:
        raise LabError(f"unknown internal mode {mode}")


def isolated(setup):
    parent_ids = setup["parent_ns"]
    need(
        os.getpid() == 1
        and len(parent_ids) == len(NS_TYPES)
        and all(own != parent for own, parent in zip(ns_ids(1), parent_ids)),
        "isolated network, PID, and mount namespaces are required",
    )
    tools = setup["tools"]
    links = json.loads(checked([tools["ip"], "-j", "link", "show"]))
    need([link["ifname"] for link in links] == ["lo"], "private network namespace must contain only lo")
    os.environ["SURGE_M2_NETNS"] = ns_ids(1)[0]
    versions = [
        os.uname().release,
        checked([tools["ip"], "-Version"]),
        checked([tools["nft"], "--version"]),
        checked([setup["sing_box"], "version"]).splitlines()[0],
    ]
    print("[ENV] " + " | ".join(versions), flush=True)
    lab = Lab(setup)
    try:
        lab.scenarios()
    except BaseException:
        try:
            lab.cleanup()
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"[WARN] worker cleanup: {exc}", file=sys.stderr)
        raise
    else:
        lab.cleanup()


def stop_isolated(process):
    if process.poll() is not None:
        return
    process.send_signal(signal.SIGSTOP)
    try:
        event = wait_until(
            lambda: os.waitid(
                os.P_PID, process.pid, os.WEXITED | os.WSTOPPED | os.WNOHANG | os.WNOWAIT
            ),
            "could not stop the namespace supervisor",
        )
        if event.si_code == os.CLD_STOPPED:
            try:
                children = Path(f"/proc/{process.pid}/task/{process.pid}/children").read_text().split()
            except OSError:
                children = []
            if children:
                for pid in children:
                    try:
                        os.kill(int(pid), signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            else:
                process.kill()
    finally:
        process.send_signal(signal.SIGCONT)
    process.wait(timeout=5)


def launch():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, help="absolute path to Linux surge-server executable")
    parser.add_argument("--sing-box", required=True, help="absolute path to verified sing-box 1.14.7 executable")
    parser.add_argument("--timeout", type=int, default=AUTO_TIMEOUT, help="whole lab timeout in seconds")
    for tool in ("ip", "nft", "python3"):
        parser.add_argument(f"--{tool}", help=f"executable path (default: resolve {tool} on PATH)")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if sys.platform != "linux" or os.geteuid() != 0:
        raise MissingDependency("run from Linux as root with namespace and network administration capabilities")

    tools = {}
    missing = []
    for tool in ("ip", "nft", "python3", "unshare", "nsenter", "mount"):
        path = shutil.which(getattr(args, tool.replace("-", "_"), None) or tool)
        if path:
            tools[tool] = os.path.abspath(path)
        else:
            missing.append(tool)
    if missing:
        raise MissingDependency(f"missing executable(s): {', '.join(missing)}")
    if not Path("/dev/net/tun").exists():
        raise MissingDependency("/dev/net/tun is missing")
    for label, path in (("--server", args.server), ("--sing-box", args.sing_box)):
        if not os.path.isabs(path) or not os.access(path, os.X_OK):
            raise MissingDependency(f"{label} must be an absolute executable path: {path}")

    # M2-11: Host default namespace snapshot BEFORE launch
    before_host = host_snapshot(tools)

    process = None
    workdir = None
    status = None
    try:
        workdir = tempfile.mkdtemp(prefix="surge-m2-", dir="/tmp")
        setup = {
            "tools": tools,
            "parent_ns": ns_ids("self"),
            "workdir": workdir,
            "server": os.path.abspath(args.server),
            "sing_box": os.path.abspath(args.sing_box),
        }
        command = [
            tools["unshare"],
            "--net",
            "--mount",
            "--propagation",
            "private",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "--",
            tools["python3"],
            "-B",
            str(SCRIPT),
            "_run",
            json.dumps(setup),
        ]
        process = subprocess.Popen(command, start_new_session=True)
        status = process.wait(timeout=args.timeout)
    finally:
        if process is not None:
            stop_isolated(process)
        if workdir is not None and Path(workdir).exists():
            shutil.rmtree(workdir)

    if status != 0:
        return status

    # M2-11: Verify zero host default namespace pollution & clean temp dir removal
    after_host = host_snapshot(tools)
    need(
        before_host == after_host,
        f"M2-11 host default namespace was polluted!\nbefore={before_host}\nafter={after_host}",
    )
    need(not Path(workdir).exists(), f"M2-11 temporary workdir not cleaned: {workdir}")
    report(
        "M2-11",
        "host default namespace zero pollution",
        "links, IPv4/IPv6 rules & routes, nftables ruleset, and temp directory 100% identical before and after",
    )
    return 0


def main():
    try:
        if len(sys.argv) > 1 and sys.argv[1].startswith("_"):
            mode, *args = sys.argv[1:]
            if mode == "_run":
                isolated(json.loads(args[0]))
            else:
                worker(mode, args)
            return 0
        return launch()
    except MissingDependency as exc:
        print(f"[SKIP] {exc}", file=sys.stderr)
        return MISSING
    except subprocess.TimeoutExpired as exc:
        print(f"[FAIL] exceeded {exc.timeout:.3g}s timeout ({Path(exc.cmd[0]).name})", file=sys.stderr)
    except (LabError, OSError) as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
    except KeyboardInterrupt:
        print("[FAIL] interrupted", file=sys.stderr)
        return 130
    return 1


if __name__ == "__main__":
    sys.exit(main())
