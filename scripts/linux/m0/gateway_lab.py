"""Run M0's disposable single-NIC gateway experiment on Linux."""

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
import fixtures as net


SCRIPT = Path(__file__).resolve()
FIXTURES = SCRIPT.with_name("fixtures.py")
TUN = "m0tun"
POLICY_TABLE = "100"
MARK = "0x42"
ROLLBACK_SECONDS = 3
MANAGEMENT_BLACKHOLE = ("blackhole", f"{net.UNMANAGED}/32")
NS_TYPES = ("net", "pid", "mnt")
AUTO_TIMEOUT = 90
MISSING = 77
WIRE_PORTS = {"tcp": ("tcp", net.ECHO_PORT), "udp": ("udp", net.ECHO_PORT),
              "dns_tcp": ("tcp", 53), "dns_udp": ("udp", 53)}
UPSTREAM_SOURCES = {"managed": net.MANAGED, "snat": net.GATEWAY}
DROP_COUNTERS = ("dns_input_tcp", "dns_input_udp", *(f"deny_{probe}" for probe in WIRE_PORTS))
UPSTREAM_TABLE = "m0_observe"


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
    need(os.environ.get("SURGE_M0_NETNS") == ns_ids(1)[0] != ns_ids("self")[0],
         "lab workers require the isolated launcher")


def checked(argv, **kwargs):
    result = subprocess.run(argv, text=True, capture_output=True, timeout=5, **kwargs)
    if result.returncode:
        raise LabError(f"{Path(argv[0]).name} {' '.join(argv[1:])}: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout.strip()


def wait_until(predicate, message, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.03)
    raise LabError(message)


def report(label, detail):
    print(f"[PASS] {label} | {detail}", flush=True)


def counter_text(counts):
    return ", ".join(f"{name}={packets}" for name, packets in counts.items())


class Lab:
    def __init__(self, setup):
        self.tools = setup["tools"]
        self.workdir = Path(setup["workdir"])
        self.processes = []
        self.namespaces = {}
        self.mode = None

    def spawn(self, name, argv):
        log = self.workdir / f"{name}.log"
        with log.open("wb") as stream:
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stream, stderr=stream)
        self.processes.append((process, log))
        return process, log

    @staticmethod
    def alive(worker):
        process, log = worker
        need(process.poll() is None, f"{log.name} exited ({process.returncode})\n{log.read_text(errors='replace')[-2400:]}")
        return True

    def cleanup(self):
        for process, _ in reversed(self.processes):
            if process.poll() is None:
                process.terminate()
        for process, _ in reversed(self.processes):
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    def add_namespace(self, name):
        worker = self.spawn(f"ns-{name}", [self.tools["unshare"], "--net", "--mount", "--propagation", "private",
                                          "--", self.tools["python3"], "-B", str(SCRIPT), "_hold"])
        pid = worker[0].pid
        root_net, _, root_mount = ns_ids(1)

        def ready():
            self.alive(worker)
            child_net, _, child_mount = ns_ids(pid)
            return child_net != root_net and child_mount != root_mount

        wait_until(ready, f"could not create {name} namespace")
        self.namespaces[name] = pid
        self.ip(name, "link", "set", "lo", "up")

    def argv(self, node, *command):
        if node is None:
            return list(command)
        entry = f"/proc/{self.namespaces[node]}/ns"
        return [self.tools["nsenter"], f"--net={entry}/net", f"--mount={entry}/mnt", "--", *command]

    def run(self, node, *command, **kwargs):
        return checked(self.argv(node, *command), **kwargs)

    def ip(self, node, *args):
        return self.run(node, self.tools["ip"], *args)

    def configure_node(self, name, interface, ipv4, ipv6=None):
        self.ip(name, "addr", "add", ipv4, "dev", interface)
        if ipv6:
            self.ip(name, "-6", "addr", "add", ipv6, "dev", interface, "nodad")
        self.ip(name, "link", "set", interface, "up")

    def topology(self):
        for node in ("router", "gateway", "managed", "unmanaged", "upstream"):
            self.add_namespace(node)

        self.ip(None, "link", "add", "lan", "type", "bridge", "mcast_snooping", "0")
        self.ip(None, "link", "set", "lan", "up")
        for name, ip4, ip6 in (
            ("router", net.LAN_ROUTER, net.ROUTER6), ("gateway", net.GATEWAY, None),
            ("managed", net.MANAGED, net.MANAGED6), ("unmanaged", net.UNMANAGED, None),
        ):
            self.ip(None, "link", "add", f"lan-{name}", "type", "veth", "peer", "name", "lan0",
                    "netns", str(self.namespaces[name]))
            self.ip(None, "link", "set", f"lan-{name}", "master", "lan", "up")
            self.configure_node(name, "lan0", f"{ip4}/24", f"{ip6}/64" if ip6 else None)

        self.ip("router", "link", "add", "wan0", "type", "veth", "peer", "name", "wan0",
                "netns", str(self.namespaces["upstream"]))
        self.configure_node("router", "wan0", f"{net.UPLINK_ROUTER}/24", f"{net.UPLINK_ROUTER6}/64")
        self.configure_node("upstream", "wan0", f"{net.PRIMARY}/24", f"{net.UPSTREAM6}/64")
        for address in (net.SOCKS, net.BACKUP):
            self.ip("upstream", "addr", "add", f"{address}/24", "dev", "wan0")

        for node, gateway in (("gateway", net.LAN_ROUTER), ("managed", net.GATEWAY),
                              ("unmanaged", net.LAN_ROUTER)):
            self.ip(node, "route", "add", "default", "via", gateway, "dev", "lan0")
        self.ip("upstream", "route", "add", "default", "via", net.UPLINK_ROUTER, "dev", "wan0")
        self.ip("upstream", "-6", "route", "add", "default", "via", net.UPLINK_ROUTER6, "dev", "wan0")
        self.ip("managed", "-6", "route", "add", "default", "via", net.ROUTER6, "dev", "lan0")
        # Fix the endpoints of the point-to-point WAN link for the IPv6 route test.
        for node, peer, peer_address in (("router", "upstream", net.UPSTREAM6),
                                         ("upstream", "router", net.UPLINK_ROUTER6)):
            link = json.loads(self.ip(peer, "-j", "link", "show", "dev", "wan0"))[0]
            self.ip(node, "-6", "neigh", "add", peer_address, "lladdr", link["address"], "nud", "permanent", "dev", "wan0")

        for node in ("router", "gateway"):
            self.run(node, self.tools["python3"], "-B", str(SCRIPT), "_sysctls", node)
        self.ip("gateway", "route", "add", "unreachable", "default", "metric", "32767", "table", POLICY_TABLE)
        self.ip("gateway", "rule", "add", "pref", "100", "fwmark", MARK, "lookup", POLICY_TABLE)
        self.rules("blocked")
        self.observe_upstream()

        for name, node in (("upstream", "upstream"), ("management", "gateway")):
            ready = self.workdir / f"{name}.ready"
            worker = self.spawn(f"fixture-{name}", self.argv(node, self.tools["python3"], "-B", str(FIXTURES),
                                                             "serve", name, str(ready)))
            wait_until(lambda: self.alive(worker) and ready.exists(), f"{name} did not bind its sockets")

    def observe_upstream(self):
        counters = []
        rules = []
        probes = {"total": "", **{name: f"{proto} dport {port} " for name, (proto, port) in WIRE_PORTS.items()}}
        for source, address in UPSTREAM_SOURCES.items():
            for probe, match in probes.items():
                name = f"{source}_{probe}"
                counters.append(f"counter {name} {{}}")
                rules.append(f"ip saddr {address} {match}counter name {name}")
        objects = "\n".join(counters)
        matches = "\n".join(rules)
        self.run("upstream", self.tools["nft"], "-f", "-", input=f'''table ip {UPSTREAM_TABLE} {{
            {objects}
            chain observed_input {{
                type filter hook input priority filter; policy accept;
                {matches}
            }}
        }}''')

    def rules(self, mode):
        proxy = mode == "proxy"
        fallback = mode == "fallback"
        nat_target = net.PRIMARY if proxy else net.BACKUP
        captured = f'iifname "lan0" ip saddr {net.MANAGED}'
        external = f"ip daddr {net.UPLINK}"
        dns = f"ip daddr {net.GATEWAY} meta l4proto {{ tcp, udp }} th dport 53"
        steer_dns = f"{captured} {dns} dnat to {nat_target}" if proxy or fallback else ""
        mark_tun = f"{captured} {external} counter name marked_uplink meta mark set {MARK}" if proxy else ""
        outgoing = f'oifname "lan0" ip daddr {net.SOCKS} counter name socks_out' if proxy else ""
        tun_rules = f'''
            {captured} oifname "{TUN}" {external} counter name tun_forward accept
            iifname "{TUN}" oifname "lan0" ip daddr {net.MANAGED} ct state established counter name tun_return accept
        ''' if proxy else ""
        direct_rules = f'''
            {captured} oifname "lan0" {external} counter name direct_forward accept
            iifname "lan0" oifname "lan0" ip daddr {net.MANAGED} ct state established counter name direct_return accept
        ''' if fallback else ""
        denied_forward = "\n".join(
            f"{captured} {external} {proto} dport {port} counter name deny_{probe} drop"
            for probe, (proto, port) in WIRE_PORTS.items()
        )
        denied_counters = "\n".join(f"counter deny_{probe} {{}}" for probe in WIRE_PORTS)
        snat = f'{captured} oifname "lan0" {external} snat to {net.GATEWAY}' if fallback else ""
        replace = "delete table ip m0\n" if self.mode else ""
        rules = f'''{replace}table ip m0 {{
            counter marked_uplink {{}}
            counter dns_input_tcp {{}}
            counter dns_input_udp {{}}
            {denied_counters}
            counter socks_out {{}}
            counter tun_forward {{}}
            counter tun_return {{}}
            counter direct_forward {{}}
            counter direct_return {{}}
            chain m0_dns {{
                type nat hook prerouting priority dstnat; policy accept;
                {steer_dns}
            }}
            chain m0_mark {{
                type filter hook prerouting priority -90; policy accept;
                {mark_tun}
            }}
            chain m0_input {{
                type filter hook input priority filter; policy accept;
                {captured} ip daddr {net.GATEWAY} tcp dport 53 counter name dns_input_tcp drop
                {captured} ip daddr {net.GATEWAY} udp dport 53 counter name dns_input_udp drop
            }}
            chain m0_output {{
                type filter hook output priority filter; policy accept;
                {outgoing}
            }}
            chain m0_forward {{
                type filter hook forward priority filter; policy drop;
                {tun_rules}
                {direct_rules}
                {denied_forward}
            }}
            chain m0_snat {{
                type nat hook postrouting priority srcnat; policy accept;
                {snat}
            }}
        }}'''
        self.run("gateway", self.tools["nft"], "-f", "-", input=rules)
        self.mode = mode

    def probe(self, node, protocol, address, expected, *, send_only=False):
        action = "send" if send_only else "probe"
        argv = self.argv(node, self.tools["python3"], "-B", str(FIXTURES), action, protocol, address)
        result = subprocess.run(argv, text=True, capture_output=True, timeout=4)
        actual = result.stdout.strip()
        description = f"{node} {protocol} to {address} expected {expected or 'blocked'}"
        if expected is None:
            need(result.returncode == 3, f"{description}, got {actual or result.stderr.strip()}")
        else:
            need(result.returncode == 0 and expected == actual, f"{description}, got {actual or result.stderr.strip()}")

    def traffic(self, node, source, dns_address, resolver):
        for protocol in ("tcp", "udp"):
            self.probe(node, protocol, net.PRIMARY, source)
            self.probe(node, f"dns-{protocol}", dns_address, f"{source} {resolver}")

    def packet_counts(self, node, table):
        output = self.run(node, self.tools["nft"], "-j", "list", "table", "ip", table)
        counters = (entry["counter"] for entry in json.loads(output)["nftables"] if "counter" in entry)
        return {counter["name"]: counter["packets"] for counter in counters}

    def packet_delta(self, node, table, before):
        after = self.packet_counts(node, table)
        return {name: after[name] - packets for name, packets in before.items()}

    def verify_observer(self, node, source):
        before = self.packet_counts("upstream", UPSTREAM_TABLE)
        self.traffic(node, UPSTREAM_SOURCES[source], net.BACKUP, net.BACKUP)
        deltas = self.packet_delta("upstream", UPSTREAM_TABLE, before)
        names = (f"{source}_{probe}" for probe in ("total", *WIRE_PORTS))
        observed = {name: deltas.get(name, 0) for name in names}
        need(all(packets > 0 for packets in observed.values()), f"upstream observer missed positive traffic: {observed}")

        before = self.packet_counts("upstream", UPSTREAM_TABLE)
        for protocol, target in (("udp", net.PRIMARY), ("dns-udp", net.BACKUP)):
            self.probe(node, protocol, target, "sent", send_only=True)
        names = (f"{source}_udp", f"{source}_dns_udp")

        def received():
            deltas = self.packet_delta("upstream", UPSTREAM_TABLE, before)
            hits = {name: deltas[name] for name in names}
            return hits if all(packets > 0 for packets in hits.values()) else None

        one_way = wait_until(received, f"upstream observer missed send-only traffic from {source}")
        return f"{counter_text(observed)}, send-only {counter_text(one_way)}"

    def verify_blocked(self, label, *, unreachable=False):
        upstream_before = self.packet_counts("upstream", UPSTREAM_TABLE)
        gateway_before = self.packet_counts("gateway", "m0")
        targets = (("tcp", net.PRIMARY), ("udp", net.PRIMARY),
                   ("dns-tcp", net.GATEWAY), ("dns-udp", net.GATEWAY),
                   ("dns-tcp", net.BACKUP), ("dns-udp", net.BACKUP))
        # Send first so the response probes also leave time for one-way packets to arrive.
        for protocol, target in targets:
            if protocol.endswith("udp"):
                self.probe("managed", protocol, target, "sent", send_only=True)
        for protocol, target in targets:
            self.probe("managed", protocol, target, None)

        upstream = self.packet_delta("upstream", UPSTREAM_TABLE, upstream_before)
        need(not any(upstream.values()), f"{label}: upstream received blocked traffic: {counter_text(upstream)}")
        deltas = self.packet_delta("gateway", "m0", gateway_before)
        drops = {name: deltas[name] for name in DROP_COUNTERS}
        if unreachable:
            need(deltas["marked_uplink"] > 0 and not any(drops.values()),
                 f"{label}: expected marked traffic to hit the unreachable route before input/forward: "
                 f"marked_uplink={deltas['marked_uplink']}, {counter_text(drops)}")
            evidence = f"marked_uplink={deltas['marked_uplink']}, policy route unreachable before input/forward"
        else:
            need(all(packets > 0 for packets in drops.values()),
                 f"{label}: expected input DNS and forward drop hits: {counter_text(drops)}")
            evidence = counter_text(drops)
        report(label, f"upstream deltas [{counter_text(upstream)}], {evidence}")

    def management(self, node="unmanaged", reachable=True):
        self.probe(node, "http", net.GATEWAY, "m0-management" if reachable else None)

    def ipv6(self):
        route = json.loads(self.ip("managed", "-6", "-j", "route", "get", net.UPSTREAM6))[0]
        need(route.get("gateway") == net.ROUTER6, f"managed IPv6 next hop changed: {route}")
        try:
            self.probe("managed", "tcp", net.UPSTREAM6, net.MANAGED6)
        except LabError as exc:
            neighbors = [f"{node}: {self.ip(node, '-6', 'neigh', 'show')}"
                         for node in ("managed", "router", "upstream")]
            raise LabError(f"{exc}\n" + "\n".join(neighbors)) from exc

    def direct_client(self):
        self.traffic("unmanaged", net.UNMANAGED, net.BACKUP, net.BACKUP)

    def gateway_evidence(self, before, *names):
        deltas = self.packet_delta("gateway", "m0", before)
        observed = {name: deltas[name] for name in names}
        need(all(packets > 0 for packets in observed.values()), f"expected fresh gateway hits: {observed}")
        return counter_text(observed)

    def dns_stub(self):
        for protocol in ("dns-tcp", "dns-udp"):
            self.probe("gateway", protocol, net.STUB, f"127.0.0.1 {net.STUB}")

    def baseline(self):
        self.direct_client()
        self.management()
        self.management("managed")
        self.ipv6()
        self.dns_stub()
        report("kernel baseline", f"unmanaged TCP/UDP, DNS TCP/UDP 53 source={net.UNMANAGED}, "
               f"IPv6 bypass source={net.MANAGED6} via={net.ROUTER6}, HTTP and local DNS stub reachable")
        # Calibrate both leak sources over the private WAN before testing zero deltas.
        self.ip("managed", "route", "replace", "default", "via", net.LAN_ROUTER, "dev", "lan0")
        try:
            managed = self.verify_observer("managed", "managed")
        finally:
            self.ip("managed", "route", "replace", "default", "via", net.GATEWAY, "dev", "lan0")
        snat = self.verify_observer("gateway", "snat")
        report("upstream observer calibration", f"{managed}; gateway-source control {snat}")
        self.verify_blocked("initial policy")

    def assert_blackhole(self):
        routes = json.loads(self.ip("gateway", "-j", "route", "show", "table", "main", "exact", MANAGEMENT_BLACKHOLE[1]))
        need(len(routes) == 1 and routes[0].get("type") == "blackhole", f"management blackhole inactive: {routes}")

    def rollback(self, *, confirm=False):
        self.management()
        route = self.ip("gateway", "route", "get", net.UNMANAGED)
        transaction = Path(tempfile.mkdtemp(prefix="rollback-", dir=self.workdir))
        worker = self.spawn(transaction.name, self.argv("gateway", self.tools["python3"], "-B", str(SCRIPT),
                                                              "_rollback", self.tools["ip"], str(transaction)))
        wait_until(lambda: self.alive(worker) and (transaction / "ready").is_file(),
                   "rollback timer did not install the bad route")
        self.assert_blackhole()
        self.management(reachable=False)
        self.management("managed")
        self.assert_blackhole()
        self.alive(worker)
        if confirm:
            (transaction / "confirm").touch(exist_ok=False)
        status = worker[0].wait(timeout=ROLLBACK_SECONDS + 5)
        outcome = worker[1].read_text(errors="replace").strip()
        expected = "confirmed" if confirm else "rolled back"
        need(status == 0 and outcome == expected, f"rollback worker exited {status}: {outcome[-1000:]}")
        if confirm:
            self.assert_blackhole()
            self.management(reachable=False)
            self.ip("gateway", "route", "del", *MANAGEMENT_BLACKHOLE)
        need(self.ip("gateway", "route", "get", net.UNMANAGED) == route, "management route was not restored")
        self.management()
        self.dns_stub()
        if self.mode == "blocked":
            self.verify_blocked("blocked policy after management change")
        else:
            self.verify_proxy("active forwarding after management rollback")
        label = "confirmed route change" if confirm else "unconfirmed route rollback"
        result = "retained by worker and removed by lab" if confirm else f"reverted after {ROLLBACK_SECONDS}s"
        report(f"{label} ({self.mode})", f"blackhole {result}; unmanaged HTTP lost then restored, "
               "managed HTTP reachable during fault, loopback DNS TCP/UDP healthy")

    def sing_box(self, node, name, config):
        path = self.workdir / f"{name}.json"
        path.write_text(json.dumps({"log": {"level": "info"}, **config}), encoding="utf-8")
        binary = self.tools["sing-box"]
        self.run(node, binary, "check", "-c", str(path))
        return self.spawn(name, self.argv(node, binary, "run", "-c", str(path)))

    def proxy_upstream(self):
        self.run("gateway", self.tools["mount"], "-n", "-t", "sysfs", "sysfs", "/sys")
        try:
            self.ip("gateway", "tuntap", "add", "dev", "m0tuncheck", "mode", "tun")
        except LabError as exc:
            raise MissingDependency(f"could not create Linux TUN: {exc}") from exc
        self.ip("gateway", "link", "del", "m0tuncheck")

        worker = self.sing_box("upstream", "socks", {
            "inbounds": [{"type": "socks", "listen": net.SOCKS, "listen_port": net.SOCKS_PORT}],
            "outbounds": [{"type": "direct", "tag": "egress", "inet4_bind_address": net.SOCKS}],
            "route": {"rules": [{"ip_cidr": [f"{net.PRIMARY}/32"], "action": "route", "outbound": "egress"},
                                {"action": "reject"}]},
        })
        # Check the private SOCKS listener without requiring client-side utilities.
        code = f"import socket; socket.create_connection(({net.SOCKS!r}, {net.SOCKS_PORT}), 0.15).close()"

        def listening():
            self.alive(worker)
            try:
                self.run("gateway", self.tools["python3"], "-B", "-c", code)
            except LabError:
                return False
            return True

        wait_until(listening, "upstream SOCKS listener did not start")

    def proxy_gateway(self, name):
        worker = self.sing_box("gateway", name, {
            "inbounds": [{"type": "tun", "interface_name": TUN, "address": ["172.31.255.1/30"],
                          "mtu": 1500, "auto_route": False, "stack": "system"}],
            "outbounds": [{"type": "socks", "tag": "proxy", "server": net.SOCKS,
                           "server_port": net.SOCKS_PORT, "version": "5"}],
            "route": {"rules": [{"source_ip_cidr": [f"{net.MANAGED}/32"],
                                 "ip_cidr": [f"{net.PRIMARY}/32"], "action": "route", "outbound": "proxy"},
                                {"action": "reject"}]},
        })

        def ready():
            self.alive(worker)
            links = json.loads(self.ip("gateway", "-j", "link", "show"))
            return any(link["ifname"] == TUN and "UP" in link["flags"] for link in links)

        wait_until(ready, "sing-box TUN did not start")
        self.ip("gateway", "route", "add", "default", "dev", TUN, "metric", "10", "table", POLICY_TABLE)
        self.rules("proxy")
        return worker

    def verify_proxy(self, label):
        before = self.packet_counts("gateway", "m0")
        self.traffic("managed", net.SOCKS, net.GATEWAY, net.PRIMARY)
        self.management()
        self.dns_stub()
        evidence = self.gateway_evidence(before, "tun_forward", "tun_return", "socks_out")
        report(label, f"managed TCP/UDP and DNS TCP/UDP 53 source={net.SOCKS}, resolver={net.PRIMARY}, {evidence}")

    def kill_gateway(self, worker):
        self.alive(worker)
        process = worker[0]
        process.kill()
        need(process.wait(timeout=5) == -signal.SIGKILL, "gateway proxy did not exit via SIGKILL")
        routes = json.loads(self.ip("gateway", "-j", "route", "show", "table", POLICY_TABLE))
        need(len(routes) == 1 and routes[0].get("type") == "unreachable", f"unexpected policy table after SIGKILL: {routes}")

    def fallback(self):
        # Verify the local upstream and approved alternate resolver before opening transit.
        self.traffic("gateway", net.GATEWAY, net.BACKUP, net.BACKUP)
        self.rules("fallback")
        upstream_before = self.packet_counts("upstream", UPSTREAM_TABLE)
        gateway_before = self.packet_counts("gateway", "m0")
        self.traffic("managed", net.GATEWAY, net.GATEWAY, net.BACKUP)
        upstream = self.packet_delta("upstream", UPSTREAM_TABLE, upstream_before)
        snat = {f"snat_{probe}": upstream[f"snat_{probe}"] for probe in WIRE_PORTS}
        need(all(packets > 0 for packets in snat.values()), f"upstream observer missed actual SNAT: {snat}")
        self.direct_client()
        self.management()
        route = json.loads(self.ip("managed", "-j", "route", "get", net.PRIMARY))[0]
        need(route.get("gateway") == net.GATEWAY, f"managed IPv4 next hop changed: {route}")
        evidence = self.gateway_evidence(gateway_before, "direct_forward", "direct_return")
        report("explicit direct fallback", f"managed TCP/UDP and DNS TCP/UDP 53 source={net.GATEWAY}, "
               f"resolver={net.BACKUP}, next hop still {net.GATEWAY}, {evidence}, upstream {counter_text(snat)}")

    def scenarios(self, baseline_only):
        self.topology()
        self.baseline()
        if baseline_only:
            print("[SKIP] sing-box TUN, SIGKILL policies and proxy recovery (--baseline-only)", flush=True)
            self.rollback()
            self.rollback(confirm=True)
            return

        self.proxy_upstream()
        first = self.proxy_gateway("gateway-proxy")
        self.verify_proxy("real sing-box TUN")
        self.direct_client()
        self.ipv6()
        report("control paths with TUN", "unmanaged IPv4 and DNS stayed direct; managed IPv6 bypassed TUN")

        self.kill_gateway(first)
        self.verify_blocked("SIGKILL default policy", unreachable=True)
        self.direct_client()
        self.ipv6()
        self.management()
        self.dns_stub()
        report("control paths after SIGKILL", "unmanaged IPv4/DNS, IPv6, management HTTP and loopback DNS stayed reachable")
        self.rules("blocked")
        self.rollback()
        self.rollback(confirm=True)

        second = self.proxy_gateway("gateway-before-fallback")
        self.verify_proxy("proxy after default block")
        self.kill_gateway(second)
        self.verify_blocked("SIGKILL before fallback", unreachable=True)
        self.fallback()
        self.rules("blocked")
        self.verify_blocked("block restored before proxy restart")
        self.proxy_gateway("gateway-recovered")
        self.verify_proxy("proxy restored after fallback")
        self.rollback()


def worker(mode, args):
    child_guard()
    if mode == "_hold":
        signal.pause()
    elif mode == "_sysctls":
        def set_sysctl(name, value):
            (Path("/proc/sys/net") / name.replace(".", "/")).write_text(f"{value}\n", encoding="ascii")

        set_sysctl("ipv4.ip_forward", 1)
        set_sysctl("ipv6.conf.all.forwarding", int(args == ["router"]))
        for interface in ("all", "default", "lan0"):
            for name in ("send_redirects", "accept_redirects", "rp_filter"):
                set_sysctl(f"ipv4.conf.{interface}.{name}", 0)
    elif mode == "_rollback":
        ip, directory = args
        transaction = Path(directory)
        confirmed = False
        checked([ip, "route", "add", *MANAGEMENT_BLACKHOLE])
        try:
            deadline = time.monotonic() + ROLLBACK_SECONDS
            (transaction / "ready").touch(exist_ok=False)
            while time.monotonic() < deadline:
                if (transaction / "confirm").is_file():
                    confirmed = time.monotonic() < deadline
                    break
                time.sleep(min(0.03, max(0, deadline - time.monotonic())))
        finally:
            if not confirmed:
                checked([ip, "route", "del", *MANAGEMENT_BLACKHOLE])
        print("confirmed" if confirmed else "rolled back", flush=True)
    else:
        raise LabError(f"unknown internal mode {mode}")


def isolated(setup):
    parent_ids = setup["parent_ns"]
    need(os.getpid() == 1 and len(parent_ids) == len(NS_TYPES)
         and all(own != parent for own, parent in zip(ns_ids(1), parent_ids)),
         "isolated network, PID and mount namespaces are required")
    tools = setup["tools"]
    links = json.loads(checked([tools["ip"], "-j", "link", "show"]))
    need([link["ifname"] for link in links] == ["lo"], "private network namespace must contain only loopback")
    os.environ["SURGE_M0_NETNS"] = ns_ids(1)[0]
    versions = [os.uname().release, checked([tools["ip"], "-Version"]), checked([tools["nft"], "--version"])]
    if not setup["baseline_only"]:
        versions.append(checked([tools["sing-box"], "version"]).splitlines()[0])
    print("[ENV] " + " | ".join(versions), flush=True)
    lab = Lab(setup)
    try:
        lab.scenarios(setup["baseline_only"])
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

    # Stop unshare before reading its children. It cannot fork or reap while stopped.
    # Leave it alive to reap namespace PID 1 after the kernel terminates the workers.
    process.send_signal(signal.SIGSTOP)
    try:
        event = wait_until(lambda: os.waitid(os.P_PID, process.pid, os.WEXITED | os.WSTOPPED | os.WNOHANG | os.WNOWAIT),
                           "could not stop the namespace supervisor")
        if event.si_code == os.CLD_STOPPED:
            try:
                children = Path(f"/proc/{process.pid}/task/{process.pid}/children").read_text().split()
            except OSError:
                # Some kernels omit this procfs entry. Let unshare --kill-child tear down the namespace.
                children = []
            if children:
                for pid in children:
                    os.kill(int(pid), signal.SIGKILL)
            else:
                process.kill()
    finally:
        process.send_signal(signal.SIGCONT)
    process.wait(timeout=5)


def launch():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-only", action="store_true", help="run kernel baseline and rollback without sing-box")
    parser.add_argument("--timeout", type=int, default=AUTO_TIMEOUT, help="whole experiment limit in seconds")
    for tool in ("ip", "nft", "python3", "sing-box"):
        parser.add_argument(f"--{tool}", help=f"executable path (default: resolve {tool} on PATH)")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if sys.platform != "linux" or os.geteuid() != 0:
        raise MissingDependency("run from Linux as root with namespace and network administration capabilities")
    tools = {}
    required = ["ip", "nft", "python3", "unshare", "nsenter"]
    if not args.baseline_only:
        required.extend(["sing-box", "mount"])
    missing = []
    for tool in required:
        path = shutil.which(getattr(args, tool.replace("-", "_"), None) or tool)
        if path:
            tools[tool] = os.path.abspath(path)
        else:
            missing.append(tool)
    if missing:
        raise MissingDependency(f"missing executable(s): {', '.join(missing)}")
    if not args.baseline_only and not Path("/dev/net/tun").exists():
        raise MissingDependency("/dev/net/tun is missing")

    interrupted = False
    waiting = False

    def on_interrupt(_signum, _frame):
        nonlocal interrupted
        if waiting and not interrupted:
            interrupted = True
            raise KeyboardInterrupt
        interrupted = True

    handlers = {sig: signal.signal(sig, on_interrupt) for sig in (signal.SIGINT, signal.SIGTERM)}
    process = None
    workdir = None
    status = None
    try:
        workdir = tempfile.mkdtemp(prefix="surge-m0-", dir="/tmp")
        setup = {"tools": tools, "parent_ns": ns_ids("self"), "workdir": workdir, "baseline_only": args.baseline_only}
        command = [tools["unshare"], "--net", "--mount", "--propagation", "private", "--pid", "--fork",
                   "--kill-child", "--mount-proc", "--", tools["python3"], "-B", str(SCRIPT), "_run", json.dumps(setup)]
        process = subprocess.Popen(command, start_new_session=True)
        waiting = True
        if interrupted:
            raise KeyboardInterrupt
        status = process.wait(timeout=args.timeout)
    finally:
        waiting = False
        failed = sys.exc_info()[0] is not None or status not in (0, None)
        try:
            if process is not None:
                stop_isolated(process)
            if workdir is not None:
                shutil.rmtree(workdir)
        except (LabError, OSError, subprocess.TimeoutExpired) as exc:
            message = f"cleanup failed for {workdir}: {exc}"
            if not failed:
                raise LabError(message) from exc
            print(f"[WARN] {message}", file=sys.stderr)
        finally:
            for sig, handler in handlers.items():
                signal.signal(sig, handler)
    if interrupted:
        raise KeyboardInterrupt
    return status


def interrupted(_signum, _frame):
    raise KeyboardInterrupt


def main():
    try:
        if len(sys.argv) > 1 and sys.argv[1].startswith("_"):
            mode, *args = sys.argv[1:]
            if mode == "_run":
                isolated(json.loads(args[0]))
            else:
                worker(mode, args)
            return 0
        signal.signal(signal.SIGTERM, interrupted)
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
