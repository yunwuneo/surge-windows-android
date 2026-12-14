"""Exercise the M1 Linux service inside disposable private namespaces."""

import argparse
import json
import os
import pwd
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
import fixtures as net


SCRIPT = Path(__file__).resolve()
FIXTURES = SCRIPT.with_name("fixtures.py")
NS_TYPES = ("net", "pid", "mnt")
TUN = "surgetun0"
TABLE = "20530"
MARK = "0x5355"
MANAGED_PRIORITIES = (32762, 32763, 32764, 32765)
MISSING = 77
DEFAULT_TIMEOUT = 150


class LabError(RuntimeError):
    pass


class MissingDependency(LabError):
    pass


def need(condition, message):
    if not condition:
        raise LabError(message)


def checked(argv, *, timeout=8, env=None):
    try:
        result = subprocess.run(argv, text=True, capture_output=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired as exc:
        raise LabError(f"timed out after {timeout}s: {Path(argv[0]).name} {' '.join(argv[1:])}") from exc
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise LabError(f"{Path(argv[0]).name} {' '.join(argv[1:])}: {detail[-1800:]}")
    return result.stdout.strip()


def ns_ids(pid):
    return [os.readlink(f"/proc/{pid}/ns/{kind}") for kind in NS_TYPES]


def wait_until(predicate, message, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.04)
    raise LabError(message)


def report(label, detail=""):
    print(f"[PASS] {label}" + (f" | {detail}" if detail else ""), flush=True)


def canonical_items(items):
    return sorted(json.dumps(item, sort_keys=True) for item in items)


def canonical_snapshot(state):
    return {
        "links": sorted(state["links"]),
        "rules": canonical_items(state["rules"]),
        "routes": canonical_items(state["routes"]),
    }


def host_snapshot(ip):
    return {
        "links": canonical_items(json.loads(checked([ip, "-j", "link", "show"]))),
        "rules4": canonical_items(json.loads(checked([ip, "-4", "-j", "rule", "show"]))),
        "rules6": canonical_items(json.loads(checked([ip, "-6", "-j", "rule", "show"]))),
        "routes4": canonical_items(json.loads(checked([ip, "-4", "-j", "route", "show", "table", "all"]))),
        "routes6": canonical_items(json.loads(checked([ip, "-6", "-j", "route", "show", "table", "all"]))),
    }


def recv_exact(sock, length):
    chunks = []
    remaining = length
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise EOFError("unexpected EOF on control socket")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def control_call(socket_path, request, *, timeout=2.0):
    payload = json.dumps(request).encode("utf-8")
    frame = struct.pack(">I", len(payload)) + payload
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(socket_path))
        sock.sendall(frame)
        header = recv_exact(sock, 4)
        (size,) = struct.unpack(">I", header)
        if size == 0 or size > 65536:
            raise LabError(f"unexpected control reply length: {size}")
        body = recv_exact(sock, size)
    return json.loads(body.decode("utf-8"))


def low_priv_ids():
    try:
        entry = pwd.getpwnam("nobody")
        return entry.pw_uid, entry.pw_gid
    except KeyError:
        return 65534, 65534


def interrupted(_signum, _frame):
    raise KeyboardInterrupt


class Lab:
    def __init__(self, setup):
        self.setup = setup
        self.tools = setup["tools"]
        self.workdir = Path(setup["workdir"])
        self.processes = []
        self.service = None
        self.server = setup["server"]
        self.sing_box = setup["sing_box"]
        # Allow a low-privileged test UID to traverse workdir to bin/ and cross-uid/,
        # while keeping state/ and runtime/ private (0700).
        os.chmod(self.workdir, 0o711)
        if not setup["topology_only"]:
            bin_dir = self.workdir / "bin"
            bin_dir.mkdir(mode=0o755, exist_ok=True)
            os.chmod(bin_dir, 0o755)
            staged_server = bin_dir / "surge-server"
            staged_kernel = bin_dir / "sing-box"
            shutil.copyfile(self.setup["server"], staged_server)
            shutil.copyfile(self.setup["sing_box"], staged_kernel)
            for staged in (staged_server, staged_kernel):
                os.chown(staged, 0, 0)
                os.chmod(staged, 0o755)
            self.server = str(staged_server)
            self.sing_box = str(staged_kernel)
        self.env = {
            **os.environ,
            "SURGE_STATE_DIR": str(self.workdir / "state"),
            "SURGE_RUNTIME_DIR": str(self.workdir / "runtime"),
            "SURGE_KERNEL": self.sing_box,
        }

    def spawn(self, name, argv, *, env=None):
        log = self.workdir / f"{name}.log"
        with log.open("wb") as stream:
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stream, stderr=stream, env=env)
        self.processes.append((name, process, log))
        return process

    def alive(self, process, name):
        need(process.poll() is None, f"{name} exited ({process.returncode})\n{self.log_tail(name)}")

    def log_tail(self, name):
        path = self.workdir / f"{name}.log"
        try:
            return path.read_text(errors="replace")[-1800:]
        except OSError:
            return ""

    def setpriv_prefix(self, uid, gid, *, net_admin=False):
        cmd = [
            self.tools["setpriv"],
            f"--reuid={uid}",
            f"--regid={gid}",
            "--clear-groups",
        ]
        if net_admin:
            cmd.extend(["--inh-caps=+net_admin", "--ambient-caps=+net_admin"])
        cmd.append("--")
        return cmd

    def run(self, *args, timeout=8, check=True, env=None, as_uid_gid=None, net_admin=False):
        command = [self.server, *map(str, args)]
        if as_uid_gid is not None:
            uid, gid = as_uid_gid
            command = [*self.setpriv_prefix(uid, gid, net_admin=net_admin), *command]
        try:
            result = subprocess.run(
                command,
                text=True,
                capture_output=True,
                timeout=timeout,
                env=self.env if env is None else env,
            )
        except subprocess.TimeoutExpired as exc:
            raise LabError(f"surge-server {' '.join(map(str, args))} timed out after {timeout}s") from exc
        if check and result.returncode:
            raise LabError(f"surge-server {' '.join(map(str, args))}: {result.stderr.strip()[-1500:]}")
        return result

    def ip(self, *args):
        return checked([self.tools["ip"], *args])

    def snapshot(self):
        rules = json.loads(self.ip("-j", "rule", "show"))
        routes = json.loads(self.ip("-j", "route", "show", "table", "all"))
        links = json.loads(self.ip("-j", "link", "show"))
        return {"rules": rules, "routes": routes, "links": [x["ifname"] for x in links]}

    def snapshot_without_lab(self):
        state = self.snapshot()
        state["routes"] = [r for r in state["routes"] if str(r.get("table")) != TABLE]
        state["rules"] = [
            r
            for r in state["rules"]
            if str(r.get("table")) != TABLE and r.get("priority") not in MANAGED_PRIORITIES
        ]
        state["links"] = [name for name in state["links"] if name != TUN]
        return state

    def preserved_routes(self, baseline):
        current = self.snapshot()
        rules = [rule for rule in current["rules"] if rule in baseline["rules"]]
        routes = [route for route in current["routes"] if route in baseline["routes"]]
        need(
            canonical_items(rules) == canonical_items(baseline["rules"])
            and canonical_items(routes) == canonical_items(baseline["routes"]),
            f"pre-existing network state changed\nbefore={baseline}\nafter={current}",
        )

    def create_peer(self):
        peer_ready = self.workdir / "peer-ready"
        hold = "from pathlib import Path; import signal, sys; Path(sys.argv[1]).touch(); signal.pause()"
        peer = self.spawn(
            "peer-ns",
            [
                self.tools["unshare"],
                "--net",
                "--mount",
                "--propagation",
                "private",
                "--pid",
                "--fork",
                "--kill-child",
                "--mount-proc",
                "--",
                self.tools["python3"],
                "-B",
                "-c",
                hold,
                str(peer_ready),
            ],
        )
        parent_net, _, parent_mnt = ns_ids(1)

        def ready():
            self.alive(peer, "peer-ns")
            if not peer_ready.exists():
                return False
            net_id, _, mnt_id = ns_ids(peer.pid)
            return net_id != parent_net and mnt_id != parent_mnt

        wait_until(ready, "could not create isolated fixture peer namespace")
        dad = Path("/proc/sys/net/ipv6/conf/default/dad_transmits")
        if dad.exists():
            dad.write_text("0")
        self.ip("link", "add", "m1svc0", "type", "veth", "peer", "name", "m1peer0")
        self.ip("link", "set", "m1peer0", "netns", str(peer.pid))
        self.ip("addr", "add", f"{net.CLIENT_IP}/30", "dev", "m1svc0")
        self.ip("link", "set", "lo", "up")
        self.ip("link", "set", "m1svc0", "up")
        peer_ns = f"/proc/{peer.pid}/ns/net"
        peer_mnt = f"/proc/{peer.pid}/ns/mnt"
        enter = [
            self.tools["nsenter"],
            f"--net={peer_ns}",
            f"--mount={peer_mnt}",
            f"--pid=/proc/{peer.pid}/ns/pid_for_children",
            "--",
        ]
        checked([*enter, self.tools["ip"], "link", "set", "lo", "up"])
        checked([*enter, self.tools["ip"], "addr", "add", f"{net.RELAY_IP}/30", "dev", "m1peer0"])
        checked([*enter, self.tools["ip"], "link", "set", "m1peer0", "up"])
        for address in net.TARGETS.values():
            checked([*enter, self.tools["ip"], "addr", "add", f"{address}/32", "dev", "lo"])
        self.ip("route", "add", "default", "via", net.RELAY_IP, "dev", "m1svc0")
        # The private peer has no default route and cannot forward packets.
        peer_default = checked([*enter, self.tools["ip"], "-4", "route", "show", "default"])
        need(not peer_default, f"fixture peer unexpectedly has a default route: {peer_default}")
        checked(
            [
                *enter,
                self.tools["python3"],
                "-B",
                "-c",
                "from pathlib import Path; Path('/proc/sys/net/ipv4/ip_forward').write_text('0')",
            ]
        )
        parent_ids = " ".join(self.setup["parent_ns"])
        fixture_env = {**os.environ, "SURGE_M1_PARENT_NS": parent_ids}
        self.spawn(
            "fixtures",
            [*enter, self.tools["python3"], "-B", str(FIXTURES), str(self.workdir)],
            env=fixture_env,
        )
        wait_until(lambda: (self.workdir / "ready").exists(), "fixture endpoints did not become ready")

    def stop_process(self, process, *, kill=False):
        if process.poll() is not None:
            return process.returncode
        process.send_signal(signal.SIGKILL if kill else signal.SIGTERM)
        try:
            return process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            return process.wait(timeout=5)

    def start_service(self, *, name="service", env=None, as_uid_gid=None, net_admin=False):
        target_env = self.env if env is None else env
        argv = [self.server, "daemon"]
        if as_uid_gid is not None:
            uid, gid = as_uid_gid
            argv = [*self.setpriv_prefix(uid, gid, net_admin=net_admin), *argv]
        self.service = self.spawn(name, argv, env=target_env)
        runtime_dir = Path(target_env["SURGE_RUNTIME_DIR"])
        wait_until(
            lambda: self.service_ready(runtime_dir=runtime_dir, process=self.service, name=name),
            "service control socket did not become ready",
            seconds=12,
        )
        self.alive(self.service, name)
        return self.service

    def service_ready(self, *, runtime_dir=None, process=None, name="service"):
        proc = self.service if process is None else process
        if proc and proc.poll() is not None:
            raise LabError(f"{name} exited ({proc.returncode})\n{self.log_tail(name)}")
        sock_path = Path(self.env["SURGE_RUNTIME_DIR"] if runtime_dir is None else runtime_dir) / "control.sock"
        if not sock_path.exists():
            return False
        try:
            reply = control_call(sock_path, {"command": "status"}, timeout=2.0)
        except (FileNotFoundError, ConnectionRefusedError, TimeoutError, EOFError, OSError):
            return False
        return reply.get("result") == "status" and isinstance(reply.get("status", {}).get("running"), bool)

    def status(self, *, env=None, as_uid_gid=None):
        return json.loads(self.run("status", env=env, as_uid_gid=as_uid_gid).stdout)

    def assert_status(self, running, tun, *, env=None, as_uid_gid=None):
        value = self.status(env=env, as_uid_gid=as_uid_gid)
        need(
            value.get("running") is running and value.get("tun_enabled") is tun,
            f"unexpected service status: {value}",
        )
        return value

    def fixture_verify(self, target, mode, expected=None):
        return net.verify(self.workdir, target, mode, expected=expected)

    def route_state(self):
        rules = json.loads(self.ip("-4", "-j", "rule", "show"))
        routes = json.loads(self.ip("-4", "-j", "route", "show", "table", TABLE))
        tun = json.loads(self.ip("-j", "link", "show", "dev", TUN))

        def has_rule(predicate, description):
            need(any(predicate(rule) for rule in rules), f"missing {description} in rules: {rules}")

        has_rule(
            lambda r: r.get("priority") == 32762
            and str(r.get("table")) == "main"
            and str(r.get("fwmark", "")).lower() == MARK
            and r.get("fwmask") in (None, "0xffffffff")
            and r.get("iif") is None,
            "priority 32762 fwmark 0x5355 lookup main rule",
        )
        has_rule(
            lambda r: r.get("priority") == 32763
            and r.get("iif") == "lo"
            and str(r.get("table")) == "main"
            and r.get("suppress_prefixlen", r.get("suppress_prefixlength")) == 0,
            "priority 32763 iif lo lookup main suppress_prefixlength 0 rule",
        )
        has_rule(
            lambda r: r.get("priority") == 32764
            and r.get("iif") == "lo"
            and r.get("src") == "172.19.0.0"
            and r.get("srclen") == 30
            and str(r.get("table")) == TABLE,
            "priority 32764 iif lo from 172.19.0.0/30 lookup 20530 rule",
        )
        has_rule(
            lambda r: r.get("priority") == 32765
            and r.get("iif") == "lo"
            and r.get("src") == "0.0.0.0"
            and r.get("srclen") in (None, 32)
            and str(r.get("table")) == TABLE,
            "priority 32765 iif lo from 0.0.0.0/32 lookup 20530 rule",
        )
        need(
            any(route.get("dst") == "default" and route.get("dev") == TUN for route in routes),
            f"TUN table lacks its default route: {routes}",
        )
        need(tun[0].get("ifname") == TUN, f"unexpected TUN link: {tun}")
        addresses = json.loads(self.ip("-j", "addr", "show", "dev", TUN))[0].get("addr_info", [])
        need(
            any(item.get("local") == "172.19.0.1" and item.get("prefixlen") == 30 for item in addresses),
            f"unexpected TUN address: {addresses}",
        )
        rp_filter = [
            int(Path(f"/proc/sys/net/ipv4/conf/{interface}/rp_filter").read_text())
            for interface in ("all", TUN)
        ]
        need(max(rp_filter) == 1, f"TUN effective rp_filter is not strict mode: {rp_filter}")
        route = json.loads(self.ip("-4", "-j", "route", "get", net.TARGETS["relay"]))[0]
        need(route.get("dev") == TUN, f"local IPv4 default traffic bypasses TUN: {route}")

    def closed_route_state(self, baseline):
        current = self.snapshot()
        need(
            canonical_snapshot(current) == canonical_snapshot(baseline),
            f"service left network state behind\nbefore={baseline}\nafter={current}",
        )
        main = json.loads(self.ip("-4", "-j", "route", "show", "table", "main"))
        need(
            any(r.get("dst") == "default" and r.get("gateway") == net.RELAY_IP for r in main),
            f"TUN shutdown did not restore main default route: {main}",
        )

    def check_modes(self):
        for mode in ("http", "socks5"):
            self.fixture_verify("direct", mode, "direct")
            self.fixture_verify("relay", mode, "relay")
            self.fixture_verify("reject", mode, "reject")
        report("HTTP and SOCKS route selection", "DIRECT, relay, and REJECT verified on both local proxy ports")

    def raw_baseline(self):
        for target in net.TARGETS:
            self.fixture_verify(target, "raw", "direct")

    def assert_no_listeners(self):
        for port in (6152, 6153, 19090):
            try:
                with socket.create_connection(("127.0.0.1", port), 0.2):
                    procs = []
                    for entry in Path("/proc").iterdir():
                        if not entry.name.isdigit():
                            continue
                        try:
                            comm = (entry / "comm").read_text().strip()
                        except OSError:
                            comm = "?"
                        try:
                            exe = os.readlink(entry / "exe")
                        except OSError:
                            exe = "?"
                        procs.append(f"{entry.name}:{comm}:{exe}")
                    tcp = Path("/proc/net/tcp").read_text(errors="replace")
                    raise LabError(
                        f"unexpected listener at 127.0.0.1:{port}\nprocs={procs}\ntcp=\n{tcp}"
                    )
            except ConnectionRefusedError:
                pass

    def check_verify_kernel_negative(self):
        copy = self.workdir / "sing-box-neg"
        shutil.copyfile(self.sing_box, copy)
        neg_env = {**self.env, "SURGE_KERNEL": str(copy)}
        try:
            # 1. setuid bit rejected
            os.chown(copy, 0, 0)
            os.chmod(copy, 0o4755)
            res = self.run("verify-kernel", check=False, env=neg_env, timeout=15)
            need(res.returncode != 0, "verify-kernel unexpectedly accepted setuid binary")

            # 2. overly broad writable permissions rejected (0777 and 0666)
            for mode in (0o777, 0o666):
                os.chmod(copy, mode)
                res = self.run("verify-kernel", check=False, env=neg_env, timeout=15)
                need(res.returncode != 0, f"verify-kernel unexpectedly accepted mode {oct(mode)}")

            # 3. untrusted non-root owner rejected when running as root
            uid, gid = low_priv_ids()
            os.chmod(copy, 0o755)
            os.chown(copy, uid, gid)
            res = self.run("verify-kernel", check=False, env=neg_env, timeout=15)
            need(res.returncode != 0, "verify-kernel unexpectedly accepted non-root owned binary")

            # 4. tampered bytes (SHA-256 mismatch) rejected
            os.chown(copy, 0, 0)
            os.chmod(copy, 0o755)
            with copy.open("ab") as handle:
                handle.write(b"\x00")
            res = self.run("verify-kernel", check=False, env=neg_env, timeout=15)
            need(res.returncode != 0, "verify-kernel unexpectedly accepted tampered SHA-256 binary")
        finally:
            copy.unlink(missing_ok=True)
        report(
            "verify-kernel negative checks",
            "setuid, 0777/0666 permissions, untrusted owner, and tampered SHA-256 all rejected",
        )

    def check_routing_isolation_and_udp(self):
        # 1. Main table non-default subnet route stays on m1svc0 (not surgetun0)
        subnet_route = json.loads(self.ip("-4", "-j", "route", "get", net.RELAY_IP))[0]
        need(
            subnet_route.get("dev") == "m1svc0",
            f"main non-default subnet route entered TUN: {subnet_route}",
        )

        # 2. Host custom policy route (priority 31000 -> table 20531 -> m1custom0)
        #    honored for both normal local traffic and sing-box marked (0x5355) traffic
        custom_plain = json.loads(self.ip("-4", "-j", "route", "get", "203.0.113.10"))[0]
        need(
            custom_plain.get("dev") == "m1custom0",
            f"custom policy table 20531 bypassed for normal lookup: {custom_plain}",
        )
        custom_marked = json.loads(self.ip("-4", "-j", "route", "get", "203.0.113.10", "mark", MARK))[0]
        need(
            custom_marked.get("dev") == "m1custom0",
            f"custom policy table 20531 bypassed for fwmark {MARK}: {custom_marked}",
        )

        # 3. External inbound forwarding lookup does not enter surgetun0
        fwd = json.loads(
            self.ip("-4", "-j", "route", "get", net.TARGETS["direct"], "from", "198.51.100.20", "iif", "m1svc0")
        )[0]
        need(
            fwd.get("dev") == "m1svc0" and fwd.get("gateway") == net.RELAY_IP,
            f"forwarded traffic lookup entered TUN: {fwd}",
        )

        # 4. Management reply bound to host NIC IP (from 192.0.2.1) leaves via main default gateway
        mgmt = json.loads(self.ip("-4", "-j", "route", "get", "198.51.100.10", "from", net.CLIENT_IP))[0]
        need(
            mgmt.get("dev") == "m1svc0" and mgmt.get("gateway") == net.RELAY_IP,
            f"bound management reply entered TUN: {mgmt}",
        )

        # 5. Local TUN UDP traffic (DIRECT passes strict rp_filter=1, REJECT drops without leaking)
        net.verify_udp(self.workdir, "direct", expected="direct")
        net.verify_udp(self.workdir, "reject", expected="reject")
        report(
            "TUN routing isolation and UDP",
            "main subnet, priority 31000 table 20531 (plain + fwmark 0x5355), forwarded iif, bound reply, and UDP verified",
        )

    def check_corrupt_active_snapshot_fallback(self, alternate):
        # Import alternate so alternate is active (higher rev) and routing.conf is backup (lower rev).
        self.run("import", alternate, timeout=15)
        self.fixture_verify("relay", "http", "direct")
        need(self.stop_process(self.service) == 0, "daemon failed to stop before corrupt snapshot test")
        self.service = None

        state_dir = self.workdir / "state"
        slots = [state_dir / "snapshot-0.json", state_dir / "snapshot-1.json"]
        parsed = []
        for slot in slots:
            data = json.loads(slot.read_text(encoding="utf-8"))
            parsed.append((data["snapshot"]["revision"], slot))
        parsed.sort(key=lambda item: item[0])
        active_slot = parsed[-1][1]
        active_slot.write_text("{corrupt-active-snapshot", encoding="utf-8")

        offline = self.status()
        need(
            offline.get("running") is False
            and offline.get("configured") is True
            and bool(offline.get("last_error")),
            f"offline status did not report damaged snapshot: {offline}",
        )

        self.start_service()
        self.assert_status(True, False)
        # Fallback must restore routing.conf where relay -> relay.
        self.check_modes()
        # Both snapshot slots should be valid JSON again after automatic repair.
        for slot in slots:
            repaired = json.loads(slot.read_text(encoding="utf-8"))
            need("snapshot" in repaired and "checksum" in repaired, f"slot not repaired: {slot}")
        report(
            "corrupt active snapshot fallback",
            "daemon fell back to intact previous snapshot and repaired damaged slot",
        )

    def check_sigkill_singbox_recovery(self, baseline):
        st = self.assert_status(True, True)
        kernel_pid = st.get("kernel_pid")
        need(isinstance(kernel_pid, int) and kernel_pid > 0, f"missing kernel_pid in status: {st}")
        os.kill(kernel_pid, signal.SIGKILL)
        try:
            exit_code = self.service.wait(timeout=6)
        except subprocess.TimeoutExpired as exc:
            raise LabError("daemon did not exit promptly after SIGKILL sing-box") from exc
        need(exit_code != 0, "daemon unexpectedly exited 0 after SIGKILL sing-box")
        self.service = None
        self.closed_route_state(baseline)
        need(
            not (self.workdir / "state" / "linux-local-tun.json").exists(),
            "linux-local-tun.json remained after SIGKILL sing-box auto-cleanup",
        )
        self.assert_no_service_process()
        self.assert_no_listeners()
        self.raw_baseline()

        self.start_service()
        self.assert_status(True, True)
        self.route_state()
        self.fixture_verify("relay", "raw", "relay")
        report("SIGKILL sing-box recovery", "daemon auto-cleaned TUN rules/table on kernel death and resumed on restart")

    def check_cross_uid_recover_and_malicious_state(self, baseline, config):
        low_uid, low_gid = low_priv_ids()
        cross_root = self.workdir / "cross-uid"
        cross_state = cross_root / "state"
        cross_runtime = cross_root / "runtime"
        cross_root.mkdir(mode=0o755, exist_ok=True)
        os.chmod(cross_root, 0o755)
        cross_state.mkdir(mode=0o700, exist_ok=True)
        cross_runtime.mkdir(mode=0o700, exist_ok=True)
        os.chown(cross_state, low_uid, low_gid)
        os.chmod(cross_state, 0o700)
        os.chown(cross_runtime, low_uid, low_gid)
        os.chmod(cross_runtime, 0o700)

        readable_conf = cross_root / "routing.conf"
        shutil.copyfile(config, readable_conf)
        os.chmod(readable_conf, 0o644)

        cross_env = {
            **os.environ,
            "SURGE_STATE_DIR": str(cross_state),
            "SURGE_RUNTIME_DIR": str(cross_runtime),
            "SURGE_KERNEL": self.sing_box,
        }

        # 1. Start daemon as low-priv user with CAP_NET_ADMIN (mirrors systemd tun.conf)
        self.start_service(
            name="service-lowpriv",
            env=cross_env,
            as_uid_gid=(low_uid, low_gid),
            net_admin=True,
        )
        self.run("import", readable_conf, timeout=15, env=cross_env, as_uid_gid=(low_uid, low_gid))
        self.run("tun", "on", timeout=20, env=cross_env, as_uid_gid=(low_uid, low_gid))
        self.assert_status(True, True, env=cross_env, as_uid_gid=(low_uid, low_gid))
        self.route_state()

        tun_record = cross_state / "linux-local-tun.json"
        need(tun_record.is_file(), "low-priv daemon did not write linux-local-tun.json")
        rec_stat = tun_record.stat()
        need(
            rec_stat.st_uid == low_uid and rec_stat.st_gid == low_gid and stat.S_IMODE(rec_stat.st_mode) == 0o600,
            f"unexpected linux-local-tun.json ownership/mode: uid={rec_stat.st_uid} gid={rec_stat.st_gid} mode={oct(rec_stat.st_mode)}",
        )

        # 2. SIGKILL low-priv daemon and verify stale control.sock offline status works
        need(self.stop_process(self.service, kill=True) == -signal.SIGKILL, "low-priv daemon did not exit via SIGKILL")
        self.service = None
        need((cross_runtime / "control.sock").exists(), "expected stale control.sock after SIGKILL")
        offline_low = self.status(env=cross_env, as_uid_gid=(low_uid, low_gid))
        need(
            offline_low.get("running") is False
            and offline_low.get("configured") is True
            and offline_low.get("tun_enabled") is False
            and offline_low.get("tun_configured") is True,
            f"unexpected low-priv offline status after SIGKILL: {offline_low}",
        )

        # 3. Run recover as root (simulating sudo surge-server recover)
        self.run("recover", timeout=15, env=cross_env)
        self.assert_no_service_process()
        self.closed_route_state(baseline)
        need(not tun_record.exists(), "root recover left linux-local-tun.json behind")
        state_stat = cross_state.stat()
        need(
            state_stat.st_uid == low_uid
            and state_stat.st_gid == low_gid
            and stat.S_IMODE(state_stat.st_mode) == 0o700,
            f"root recover altered state dir owner/mode: {state_stat}",
        )
        for entry in cross_state.iterdir():
            st = entry.lstat()
            need(
                st.st_uid == low_uid and st.st_gid == low_gid and (stat.S_IMODE(st.st_mode) & 0o077) == 0,
                f"root recover left root-owned or overly open file {entry}: uid={st.st_uid} gid={st.st_gid} mode={oct(st.st_mode)}",
            )

        # 4. Restart as low-priv user and re-enable TUN to confirm zero ownership lockout
        self.start_service(
            name="service-lowpriv-restart",
            env=cross_env,
            as_uid_gid=(low_uid, low_gid),
            net_admin=True,
        )
        self.assert_status(True, False, env=cross_env, as_uid_gid=(low_uid, low_gid))
        self.run("tun", "on", timeout=20, env=cross_env, as_uid_gid=(low_uid, low_gid))
        self.assert_status(True, True, env=cross_env, as_uid_gid=(low_uid, low_gid))
        self.route_state()
        self.fixture_verify("relay", "raw", "relay")
        need(self.stop_process(self.service) == 0, "low-priv daemon failed to stop cleanly")
        self.service = None
        self.closed_route_state(baseline)
        self.assert_no_service_process()

        # 5. Malicious / non-enum / symlink linux-local-tun.json must be rejected without running arbitrary ip args
        for label, payload in (
            (
                "arbitrary ip args",
                json.dumps({"routes": [["route", "flush", "table", "main"]], "rules": [["link", "del", "m1svc0"]]}),
            ),
            (
                "unknown enum variant",
                json.dumps({"version": 1, "route_installed": False, "rules": ["flush_all"]}),
            ),
        ):
            tun_record.write_text(payload, encoding="utf-8")
            os.chown(tun_record, low_uid, low_gid)
            os.chmod(tun_record, 0o600)
            res = self.run("recover", check=False, timeout=15, env=cross_env)
            need(res.returncode != 0, f"recover unexpectedly accepted malicious TUN state ({label})")
            need(tun_record.exists(), f"recover silently deleted invalid TUN state ({label})")
            self.closed_route_state(baseline)
            tun_record.unlink()

        target = cross_root / "symlink-target.json"
        target.write_text(json.dumps({"version": 1, "route_installed": False, "rules": []}), encoding="utf-8")
        os.symlink(target, tun_record)
        try:
            res = self.run("recover", check=False, timeout=15, env=cross_env)
            need(res.returncode != 0, "recover unexpectedly followed symlink linux-local-tun.json")
            self.closed_route_state(baseline)
        finally:
            tun_record.unlink(missing_ok=True)
            target.unlink(missing_ok=True)

        report(
            "cross-UID recover and malicious TUN state rejection",
            "ownership preserved for low-priv restart/TUN and malicious/symlink records rejected",
        )

    def scenarios(self):
        self.create_peer()
        os.environ["SURGE_M1_PARENT_NS"] = " ".join(self.setup["parent_ns"])
        for interface in ("all", "default", "m1svc0"):
            Path(f"/proc/sys/net/ipv4/conf/{interface}/rp_filter").write_text("1")
        # Mirror systemd ProtectKernelTunables=yes so sing-box cannot weaken surgetun0 rp_filter to loose mode (2).
        checked([self.tools["mount"], "-n", "--bind", "/proc/sys", "/proc/sys"])
        checked([self.tools["mount"], "-n", "-o", "remount,ro,bind", "/proc/sys"])
        # Dedicated interface for custom policy table 20531 so lookup 20531 is distinguishable from main.
        self.ip("link", "add", "m1custom0", "type", "dummy")
        self.ip("addr", "add", "198.18.1.1/30", "dev", "m1custom0")
        self.ip("link", "set", "m1custom0", "up")
        self.ip("route", "add", "203.0.113.0/24", "dev", "m1custom0", "table", "20531")
        self.ip("rule", "add", "priority", "31000", "to", "203.0.113.0/24", "lookup", "20531")
        wait_until(
            lambda: not json.loads(self.ip("-6", "-j", "addr", "show", "tentative")),
            "IPv6 link-local addresses remained tentative",
        )
        baseline = self.snapshot_without_lab()
        self.raw_baseline()
        report("private topology baseline", "all three origins reachable directly through the private default gateway")
        if self.setup["topology_only"]:
            try:
                self.ip("tuntap", "add", "dev", "m1tuncheck", "mode", "tun")
                self.ip("link", "del", "m1tuncheck")
            except LabError as exc:
                raise MissingDependency(f"Linux TUN creation unavailable: {exc}") from exc
            self.closed_route_state(baseline)
            report("topology-only self-test", "fixtures, strict rp_filter, TUN creation, and snapshots passed")
            print("[SKIP] service scenarios (--topology-only)", flush=True)
            return

        self.run("verify-kernel", timeout=15)
        self.check_verify_kernel_negative()
        self.start_service()
        status = self.assert_status(False, False)
        self.assert_no_listeners()
        report("empty configuration", f"idle status {status}")

        config = FIXTURES.with_name("fixtures") / "routing.conf"
        self.run("validate", config, timeout=15)
        self.assert_status(False, False)
        self.assert_no_listeners()
        self.run("import", config, timeout=15)
        self.assert_status(True, False)
        self.check_modes()
        for target in net.TARGETS:
            self.fixture_verify(target, "raw", "direct")
        report("raw baseline", "all three targets reachable directly before TUN")

        self.run("tun", "on", timeout=20)
        self.assert_status(True, True)
        self.route_state()
        self.preserved_routes(baseline)
        self.check_routing_isolation_and_udp()
        for target, expected in (("direct", "direct"), ("relay", "relay"), ("reject", "reject")):
            self.fixture_verify(target, "raw", expected)
        self.check_modes()
        report("TUN traffic", "IPv4 default traffic traversed table 20530 through the private peer")
        self.run("tun", "off", timeout=20)
        self.assert_status(True, False)
        self.closed_route_state(baseline)
        for target in net.TARGETS:
            self.fixture_verify(target, "raw", "direct")
        report("TUN shutdown", "main default route and raw baseline restored")

        before = self.status()
        bad = self.workdir / "bad.conf"
        bad.write_text("[General\n[Rule]\nIP-CIDR,broken\n", encoding="utf-8")
        for label, profile in (("bad syntax", bad), ("missing egress", self.missing_egress_profile())):
            validation = self.run("validate", profile, check=False)
            need(validation.returncode != 0, f"{label} unexpectedly validated")
            result = self.run("import", profile, check=False)
            need(result.returncode != 0, f"{label} unexpectedly imported")
            need(self.status().get("running") is before.get("running"), f"{label} changed running state")
            for mode in ("http", "socks5"):
                self.fixture_verify("direct", mode, "direct")
                self.fixture_verify("relay", mode, "relay")
            report(f"{label} rejected", "previous working configuration remained available")
        need(self.stop_process(self.service) == 0, "daemon failed to stop cleanly after rejected imports")
        self.service = None
        self.start_service()
        self.assert_status(True, False)
        self.check_modes()
        report("rejected imports across restart", "previous configuration remained the persisted active profile")

        alternate = self.workdir / "alternate.conf"
        alternate.write_text(
            config.read_text(encoding="utf-8").replace(
                "198.51.100.12/32,M1 Relay", "198.51.100.12/32,DIRECT"
            ),
            encoding="utf-8",
        )
        self.run("import", alternate, timeout=15)
        self.fixture_verify("relay", "http", "direct")
        self.fixture_verify("relay", "socks5", "direct")
        self.run("rollback", timeout=15)
        self.assert_status(True, False)
        self.check_modes()
        report("configuration rollback", "previous profile restored")

        self.check_corrupt_active_snapshot_fallback(alternate)

        need(self.stop_process(self.service) == 0, "SIGTERM did not shut down the daemon cleanly")
        self.service = None
        self.closed_route_state(baseline)
        self.assert_no_service_process()
        report("SIGTERM cleanup", "daemon and kernel child stopped with routing restored")
        self.start_service()
        self.assert_status(True, False)
        self.check_modes()
        report("persistent restart", "committed profile resumed after daemon restart")

        self.run("tun", "on", timeout=20)
        self.route_state()
        need(self.stop_process(self.service) == 0, "SIGTERM with TUN did not shut down the daemon cleanly")
        self.service = None
        self.closed_route_state(baseline)
        self.assert_no_service_process()
        self.assert_no_listeners()
        self.raw_baseline()
        report("SIGTERM with TUN", "daemon and kernel exited, network snapshots and raw traffic restored")
        self.start_service()
        self.assert_status(True, True)
        self.route_state()
        self.fixture_verify("relay", "raw", "relay")
        report("persistent TUN restart", "saved TUN preference and relay route resumed")

        self.check_sigkill_singbox_recovery(baseline)

        need(self.stop_process(self.service, kill=True) == -signal.SIGKILL, "daemon did not exit via SIGKILL")
        self.service = None
        need((self.workdir / "runtime" / "control.sock").exists(), "expected stale control.sock after SIGKILL")
        offline = self.status()
        need(
            offline.get("running") is False
            and offline.get("configured") is True
            and offline.get("tun_enabled") is False
            and offline.get("tun_configured") is True
            and offline.get("kernel_pid") is None,
            f"unexpected offline status with stale control.sock: {offline}",
        )
        report("stale control.sock offline status", "status fell back cleanly after SIGKILL")

        self.run("cleanup-tun", timeout=15)
        self.assert_no_service_process()
        self.closed_route_state(baseline)
        self.assert_no_listeners()
        self.raw_baseline()
        report("ExecStopPost cleanup", "SIGKILL daemon followed by cleanup-tun removed TUN state")

        # Offline recovery must clean kernel state without requiring daemon IPC.
        self.start_service()
        self.run("tun", "on", timeout=20)
        need(self.stop_process(self.service, kill=True) == -signal.SIGKILL, "daemon did not exit via SIGKILL")
        self.service = None
        self.run("recover", timeout=15)
        self.assert_no_service_process()
        self.closed_route_state(baseline)
        self.assert_no_listeners()
        self.raw_baseline()
        self.start_service()
        self.assert_status(True, False)
        self.check_modes()
        report("offline recover", "TUN routes and service processes absent after recovery")

        need(self.stop_process(self.service) == 0, "daemon failed to stop before cross-UID recover test")
        self.service = None
        self.closed_route_state(baseline)
        self.assert_no_service_process()

        self.check_cross_uid_recover_and_malicious_state(baseline, config)

    def missing_egress_profile(self):
        path = self.workdir / "missing-egress.conf"
        path.write_text(
            """[General]
loglevel = info
http-listen = 127.0.0.1:6152
socks5-listen = 127.0.0.1:6153

[Rule]
IP-CIDR,198.51.100.11/32,Unavailable Egress,no-resolve
FINAL,DIRECT
""",
            encoding="utf-8",
        )
        return path

    def assert_no_service_process(self):
        for name, process, _ in self.processes:
            if name.startswith("service"):
                need(process.poll() is not None, f"{name} daemon process is still alive")

        tracked_execs = {self.setup["server"], self.setup["sing_box"], self.server, self.sing_box}

        def gone():
            remaining = []
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                name = ""
                try:
                    name = (entry / "comm").read_text().strip()
                    executable = os.readlink(entry / "exe")
                except OSError:
                    executable = ""
                if name in ("surge-server", "sing-box") or name.isdigit() or executable in tracked_execs:
                    try:
                        reaped, _ = os.waitpid(int(entry.name), os.WNOHANG)
                    except ChildProcessError:
                        reaped = 0
                    if not reaped:
                        remaining.append((entry.name, name))
            return not remaining

        wait_until(gone, "service or kernel process remains in the private PID namespace", seconds=5)

    def cleanup(self):
        if self.service is not None:
            self.stop_process(self.service, kill=True)
        for name, process, _ in reversed(self.processes):
            if process.poll() is None:
                self.stop_process(process, kill=name.startswith("service"))
        if not self.setup["topology_only"]:
            # Best effort in the private namespace, including failures between TUN setup steps.
            subprocess.run(
                [self.server, "cleanup-tun"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                env=self.env,
            )


def isolated(setup):
    need(os.getpid() == 1, "private PID namespace supervisor is required")
    need(
        all(current != parent for current, parent in zip(ns_ids(1), setup["parent_ns"])),
        "private network, PID, and mount namespaces are required",
    )
    links = json.loads(checked([setup["tools"]["ip"], "-j", "link", "show"]))
    need([link["ifname"] for link in links] == ["lo"], "isolated service namespace must start with loopback only")
    checked([setup["tools"]["mount"], "-n", "-t", "sysfs", "sysfs", "/sys"])
    os.environ["SURGE_M1_NETNS"] = ns_ids(1)[0]
    lab = Lab(setup)
    try:
        lab.scenarios()
    except BaseException:
        try:
            lab.cleanup()
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"[WARN] private namespace cleanup failed: {exc}", file=sys.stderr)
        raise
    else:
        lab.cleanup()


def stop_isolated(process):
    if process.poll() is not None:
        return
    process.send_signal(signal.SIGSTOP)
    try:
        wait_until(
            lambda: os.waitid(os.P_PID, process.pid, os.WEXITED | os.WSTOPPED | os.WNOHANG | os.WNOWAIT),
            "could not stop namespace supervisor",
            seconds=3,
        )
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
        if process.poll() is None:
            process.send_signal(signal.SIGCONT)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def launch(args):
    if sys.platform != "linux" or os.geteuid() != 0:
        raise MissingDependency("run inside WSL Ubuntu-24.04 as root with namespace and network administration capabilities")
    tools = {}
    required = ("ip", "unshare", "nsenter", "mount", "python3", "setpriv")
    missing = []
    for name in required:
        path = shutil.which(name)
        if path:
            tools[name] = os.path.abspath(path)
        else:
            missing.append(name)
    if missing:
        raise MissingDependency(f"missing executable(s): {', '.join(missing)}")
    executables = () if args.topology_only else (("surge-server", args.server), ("sing-box", args.sing_box))
    for label, path in executables:
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            raise MissingDependency(f"{label} executable is missing or not executable: {path}")
    if not Path("/dev/net/tun").exists():
        raise MissingDependency("/dev/net/tun is missing")
    if args.timeout <= 0:
        raise LabError("--timeout must be positive")
    capability = subprocess.run(
        [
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
            "-c",
            "pass",
        ],
        text=True,
        capture_output=True,
        timeout=5,
    )
    if capability.returncode:
        raise MissingDependency(f"private namespace capability unavailable: {capability.stderr.strip()}")

    parent_ns = ns_ids("self")
    before = host_snapshot(tools["ip"])
    workdir = tempfile.mkdtemp(prefix="surge-m1-", dir="/tmp")
    os.chmod(workdir, 0o700)
    setup = {
        "tools": tools,
        "parent_ns": parent_ns,
        "workdir": workdir,
        "server": args.server,
        "sing_box": args.sing_box,
        "topology_only": args.topology_only,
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
    process = None
    handlers = {sig: signal.signal(sig, interrupted) for sig in (signal.SIGINT, signal.SIGTERM)}
    primary_exc = None
    try:
        process = subprocess.Popen(command, start_new_session=True)
        status = process.wait(timeout=args.timeout)
        if status == MISSING:
            raise MissingDependency("private namespace lacks a required dependency; see [SKIP] above")
        if status:
            raise LabError(f"private experiment exited with status {status}")
    except subprocess.TimeoutExpired as exc:
        primary_exc = LabError(f"whole experiment exceeded {args.timeout}s")
        raise primary_exc from exc
    except BaseException as exc:
        primary_exc = exc
        raise
    finally:
        cleanup_errors = []
        try:
            if process is not None:
                stop_isolated(process)
        except BaseException as exc:
            cleanup_errors.append(f"stop_isolated failed: {exc}")
        try:
            shutil.rmtree(workdir)
        except BaseException as exc:
            cleanup_errors.append(f"remove workdir failed: {exc}")
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
        try:
            after = host_snapshot(tools["ip"])
            if ns_ids("self") != parent_ns or before != after:
                cleanup_errors.append(
                    f"host namespace network snapshot changed\nbefore={before}\nafter={after}"
                )
            elif primary_exc is None and not cleanup_errors:
                report("host namespace preserved", "links, IPv4/IPv6 routes, and policy rules match before and after")
        except BaseException as exc:
            cleanup_errors.append(f"host snapshot verification failed: {exc}")
        if cleanup_errors:
            summary = "; ".join(cleanup_errors)
            if primary_exc is None:
                raise LabError(summary)
            print(f"[WARN] cleanup/host-check issue after primary failure: {summary}", file=sys.stderr)
    return 0


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "_run":
        try:
            isolated(json.loads(sys.argv[2]))
            return 0
        except MissingDependency as exc:
            print(f"[SKIP] {exc}", file=sys.stderr)
            return MISSING
        except (LabError, OSError, subprocess.SubprocessError, AssertionError, ValueError) as exc:
            print(f"[FAIL] {exc}", file=sys.stderr)
            return 1
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, help="absolute path to the surge-server executable")
    parser.add_argument("--sing-box", required=True, help="absolute path to the verified sing-box executable")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="whole experiment deadline in seconds")
    parser.add_argument("--topology-only", action="store_true", help="self-test private topology and fixtures without the service")
    args = parser.parse_args()
    if not Path(args.server).is_absolute() or not Path(args.sing_box).is_absolute():
        parser.error("--server and --sing-box must be absolute paths")
    try:
        return launch(args)
    except MissingDependency as exc:
        print(f"[SKIP] {exc}", file=sys.stderr)
        return MISSING
    except KeyboardInterrupt:
        print("[FAIL] interrupted", file=sys.stderr)
        return 130
    except (LabError, OSError, subprocess.SubprocessError) as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
