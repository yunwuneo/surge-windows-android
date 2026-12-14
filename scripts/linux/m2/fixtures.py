"""Local wire fixtures for M2 gateway_prod_lab.py. Every address belongs to the isolated lab."""

import errno
import http.client
import os
import signal
import socket
import socketserver
import struct
import sys
import threading
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler
from pathlib import Path

# RFC 5737 / RFC 2544 / RFC 3849 lab-only addressing
LAN_ROUTER = "192.0.2.1"
GATEWAY = "192.0.2.2"
MANAGED1 = "192.0.2.3"
UNMANAGED = "192.0.2.4"
MANAGED2 = "192.0.2.5"
BYPASS_SVC = "10.99.0.10"

UPLINK = "198.18.0.0/24"
UPLINK_ROUTER = "198.18.0.1"
PRIMARY = "198.18.0.2"
SOCKS = "198.18.0.3"
BACKUP = "198.18.0.4"
PRIMARY_DNS = "198.18.0.5"
UNREACHABLE_DNS = "198.18.0.250"
STUB = "127.0.0.53"

ROUTER6 = "2001:db8:1::1"
GATEWAY6 = "2001:db8:1::2"
MANAGED1_6 = "2001:db8:1::3"
UPLINK_ROUTER6 = "2001:db8:2::1"
UPSTREAM6 = "2001:db8:2::2"

ECHO_PORT = 8081
SSH_PORT = 22
WEBUI_PORT = 8443
SOCKS_PORT = 1080
EXPLICIT_HTTP_PORT = 6152
EXPLICIT_SOCKS_PORT = 6153
DNS_INTERNAL_PORT = 1053
PROBE_TIMEOUT = 0.8

HEADER = struct.Struct("!6H")
A_RECORD = struct.Struct("!HHHIH4s")


def encode_qname(domain):
    parts = [p.encode("ascii") for p in domain.strip(".").split(".")]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def encode_question(domain):
    return encode_qname(domain) + struct.pack("!HH", 1, 1)


def read_exact(stream, length):
    data = stream.read(length)
    if len(data) != length:
        raise ValueError("truncated TCP message")
    return data


def extract_question(query):
    offset = HEADER.size
    labels = []
    while offset < len(query):
        length = query[offset]
        offset += 1
        if length == 0:
            break
        labels.append(query[offset : offset + length].decode("ascii", errors="replace"))
        offset += length
    qend = offset + 4
    return ".".join(labels), query[HEADER.size : qend]


def dns_answer(query, source, server, fail_flag=None):
    ident, flags, qd, an, ns, ar = HEADER.unpack_from(query)
    if qd != 1:
        raise ValueError("unexpected DNS qdcount")
    qname, qbytes = extract_question(query)
    if fail_flag is not None and Path(fail_flag).exists():
        # Return SERVFAIL (RCODE=2) to simulate upstream DNS pipeline failure in M2-05
        return HEADER.pack(ident, 0x8182, 1, 0, 0, 0) + qbytes
    records = [A_RECORD.pack(0xC00C, 1, 1, 0, 4, socket.inet_aton(ip)) for ip in (source, server)]
    return HEADER.pack(ident, 0x8180, 1, 2, 0, 0) + qbytes + b"".join(records)


class TCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class TCP6(TCP):
    address_family = socket.AF_INET6


class UDP(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


class EchoTCP(socketserver.StreamRequestHandler):
    # Keep higher than the lab's test span after M2-07 so M2-07's gateway-RST'd orphan
    # server socket doesn't fire a 30s FIN toward gateway during later leak assertions.
    timeout = 180

    def handle(self):
        # Support both one-shot and persistent multi-line TCP echo (for M2-03 & M2-07)
        while True:
            token = self.rfile.readline(128)
            if not token:
                break
            self.wfile.write(self.client_address[0].encode() + b" " + token)
            self.wfile.flush()


class EchoUDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(self.client_address[0].encode() + b" " + data, self.client_address)


class MockSSH(socketserver.StreamRequestHandler):
    timeout = 2

    def handle(self):
        self.wfile.write(b"SSH-2.0-m2-mock-sshd\r\n")
        self.wfile.flush()


class MockWebUI(BaseHTTPRequestHandler):
    timeout = 2

    def do_GET(self):
        body = b"m2-webui"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def make_dns_tcp_handler(fail_flag):
    class DNSTCP(socketserver.StreamRequestHandler):
        timeout = 2

        def handle(self):
            length = int.from_bytes(read_exact(self.rfile, 2), "big")
            answer = dns_answer(
                read_exact(self.rfile, length),
                self.client_address[0],
                self.server.server_address[0],
                fail_flag=fail_flag,
            )
            self.wfile.write(len(answer).to_bytes(2, "big") + answer)
            self.wfile.flush()

    return DNSTCP


def make_dns_udp_handler(fail_flag):
    class DNSUDP(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            answer = dns_answer(
                data,
                self.client_address[0],
                self.server.server_address[0],
                fail_flag=fail_flag,
            )
            sock.sendto(answer, self.client_address)

    return DNSUDP


def serve(role, ready_file, extra=None):
    listeners = []
    if role == "upstream":
        listeners.extend(
            [
                (TCP, PRIMARY, ECHO_PORT, EchoTCP),
                (UDP, PRIMARY, ECHO_PORT, EchoUDP),
                (TCP6, UPSTREAM6, ECHO_PORT, EchoTCP),
            ]
        )
        for address, flag in (
            (PRIMARY, None),
            (BACKUP, None),
            (PRIMARY_DNS, extra),
        ):
            listeners.append((TCP, address, 53, make_dns_tcp_handler(flag)))
            listeners.append((UDP, address, 53, make_dns_udp_handler(flag)))
    elif role == "gateway":
        listeners.extend(
            [
                (TCP, "0.0.0.0", SSH_PORT, MockSSH),
                (TCP, GATEWAY, WEBUI_PORT, MockWebUI),
            ]
        )
    elif role == "gateway-stub":
        listeners.extend(
            [
                (TCP, STUB, 53, make_dns_tcp_handler(None)),
                (UDP, STUB, 53, make_dns_udp_handler(None)),
            ]
        )
    elif role == "router-bypass":
        listeners.extend(
            [
                (TCP, BYPASS_SVC, ECHO_PORT, EchoTCP),
                (UDP, BYPASS_SVC, ECHO_PORT, EchoUDP),
            ]
        )
    elif role == "port53-conflict":
        bind_ip = extra or "0.0.0.0"
        listeners.extend(
            [
                (TCP, bind_ip, 53, make_dns_tcp_handler(None)),
                (UDP, bind_ip, 53, make_dns_udp_handler(None)),
            ]
        )
    else:
        raise SystemExit(f"unknown fixture role: {role}")

    with ExitStack() as stack:
        for server_type, address, port, handler in listeners:
            server = stack.enter_context(server_type((address, port), handler))
            threading.Thread(target=server.serve_forever, daemon=True).start()
        Path(ready_file).touch()
        signal.pause()


def probe(protocol, address, port_override=None, domain="exit.m2.test", send_only=False):
    if protocol == "webui":
        port = int(port_override) if port_override else WEBUI_PORT
        conn = http.client.HTTPConnection(address, port, timeout=PROBE_TIMEOUT)
        try:
            conn.request("GET", "/health")
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200 or body != b"m2-webui":
                raise ValueError(f"unexpected webui response {resp.status} {body!r}")
            return body.decode()
        finally:
            conn.close()

    if protocol == "ssh":
        port = int(port_override) if port_override else SSH_PORT
        with socket.create_connection((address, port), timeout=PROBE_TIMEOUT) as sock:
            sock.settimeout(PROBE_TIMEOUT)
            banner = sock.recv(128).decode(errors="replace").strip()
            if not banner.startswith("SSH-2.0-m2-mock-sshd"):
                raise ValueError(f"unexpected ssh banner: {banner!r}")
            return banner

    if protocol == "socks5-echo":
        proxy_ip, target_ip = address.split(",", 1)
        proxy_port = int(port_override) if port_override else EXPLICIT_SOCKS_PORT
        token = os.urandom(8).hex().encode() + b"\n"
        with socket.create_connection((proxy_ip, proxy_port), timeout=PROBE_TIMEOUT) as sock:
            sock.settimeout(PROBE_TIMEOUT)
            sock.sendall(b"\x05\x01\x00")
            if sock.recv(2) != b"\x05\x00":
                raise ValueError("socks5 greeting rejected")
            req = b"\x05\x01\x00\x01" + socket.inet_aton(target_ip) + struct.pack("!H", ECHO_PORT)
            sock.sendall(req)
            rep = sock.recv(10)
            if len(rep) < 2 or rep[1] != 0:
                raise ValueError(f"socks5 connect failed: {rep!r}")
            sock.sendall(token)
            with sock.makefile("rb") as stream:
                resp = stream.readline(128)
        source, _, returned = resp.partition(b" ")
        if returned != token:
            raise ValueError(f"socks5 echo mismatch: {resp!r}")
        return source.decode()

    dns = protocol.startswith("dns-")
    udp = protocol.endswith("udp")
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    port = int(port_override) if port_override else (53 if dns else ECHO_PORT)
    token = os.urandom(8).hex().encode() + b"\n"
    ident = int.from_bytes(os.urandom(2), "big")
    question = encode_question(domain)
    payload = HEADER.pack(ident, 0x0100, 1, 0, 0, 0) + question if dns else token

    with socket.socket(family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as sock:
        sock.settimeout(PROBE_TIMEOUT)
        sock.connect((address, port))
        if udp:
            if sock.send(payload) != len(payload):
                raise ValueError("incomplete UDP send")
            if send_only:
                return "sent"
            response = sock.recv(512)
        else:
            sock.sendall(len(payload).to_bytes(2, "big") + payload if dns else payload)
            with sock.makefile("rb") as stream:
                if dns:
                    resp_len = int.from_bytes(read_exact(stream, 2), "big")
                    response = read_exact(stream, resp_len)
                else:
                    response = stream.readline(128)

    if dns:
        if len(response) < HEADER.size:
            raise ValueError("short DNS response")
        r_ident, r_flags, r_qd, r_an, _, _ = HEADER.unpack_from(response)
        rcode = r_flags & 0x000F
        if r_ident != ident or (r_flags & 0x8000) == 0 or rcode != 0 or r_an < 2:
            raise ValueError(f"unexpected DNS header flags=0x{r_flags:04x} an={r_an}")
        record_offset = HEADER.size + len(question)
        addresses = []
        for idx in range(2):
            off = record_offset + idx * A_RECORD.size
            *rec, ip = A_RECORD.unpack_from(response, off)
            if rec[1:5] != [1, 1, 0, 4]:
                # sing-box dns cache may adjust TTL; validate type=1, class=1, rdlen=4
                if rec[1] != 1 or rec[2] != 1 or rec[4] != 4:
                    raise ValueError(f"unexpected DNS A record: {rec}")
            addresses.append(socket.inet_ntoa(ip))
        return " ".join(addresses)

    source, _, returned = response.partition(b" ")
    if returned != token:
        raise ValueError(f"echo token mismatch: got {response!r}")
    return source.decode()


def hold_tcp_conn(address, port, ready_file, cmd_file, result_file):
    """Hold a long-lived TCP echo connection open for M2-03 (Clash /connections) & M2-07 (RST test)."""
    with socket.create_connection((address, int(port)), timeout=2.0) as sock:
        sock.settimeout(2.0)
        sock.sendall(b"initial-ping\n")
        first = sock.recv(128).decode(errors="replace").strip()
        Path(ready_file).write_text(first, encoding="utf-8")
        # Wait until controller instructs us to probe again or close
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if Path(cmd_file).exists():
                cmd = Path(cmd_file).read_text(encoding="utf-8").strip()
                if cmd == "close":
                    Path(result_file).write_text("closed", encoding="utf-8")
                    return
                if cmd == "probe_alive":
                    sock.settimeout(2.0)
                    try:
                        sock.sendall(b"alive-ping\n")
                        data = sock.recv(128).decode(errors="replace").strip()
                        Path(result_file).write_text(f"ALIVE:{data}", encoding="utf-8")
                    except OSError as exc:
                        Path(result_file).write_text(f"DEAD:{exc}", encoding="utf-8")
                    return
                if cmd == "probe_rst":
                    sock.settimeout(1.5)
                    try:
                        # Send two short writes to trigger immediate RST from gateway forward chain
                        sock.sendall(b"post-switch-1\n")
                        time.sleep(0.05)
                        data = sock.recv(128)
                        if not data:
                            sock.sendall(b"post-switch-2\n")
                            data = sock.recv(128)
                        Path(result_file).write_text(f"UNEXPECTED_DATA:{data!r}", encoding="utf-8")
                    except ConnectionResetError as exc:
                        Path(result_file).write_text(f"RST:{exc}", encoding="utf-8")
                    except BrokenPipeError as exc:
                        Path(result_file).write_text(f"RST:{exc}", encoding="utf-8")
                    except OSError as exc:
                        Path(result_file).write_text(f"OSERR:{exc.errno}:{exc}", encoding="utf-8")
                    return
            time.sleep(0.03)
        Path(result_file).write_text("TIMEOUT", encoding="utf-8")


def hold_udp_same_5tuple(address, port, ready_file, cmd_file, result_file):
    """Keep a single bound UDP socket (fixed 5-tuple!) across DirectFallback -> ProxyActive for M2-07."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", 0))
        sock.settimeout(1.0)
        sock.connect((address, int(port)))
        local_port = sock.getsockname()[1]
        sock.send(b"udp-before\n")
        first = sock.recv(128).decode(errors="replace").strip()
        Path(ready_file).write_text(f"{local_port} {first}", encoding="utf-8")

        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if Path(cmd_file).exists():
                cmd = Path(cmd_file).read_text(encoding="utf-8").strip()
                if cmd == "probe_after":
                    # Retry up to 10 short sends on the EXACT SAME UDP socket (same 5-tuple)
                    last_err = None
                    for i in range(10):
                        try:
                            token = f"udp-after-{i}\n".encode()
                            sock.send(token)
                            resp = sock.recv(128).decode(errors="replace").strip()
                            Path(result_file).write_text(f"{local_port} {resp}", encoding="utf-8")
                            return
                        except OSError as exc:
                            last_err = exc
                            time.sleep(0.1)
                    Path(result_file).write_text(f"ERR:{last_err}", encoding="utf-8")
                    return
            time.sleep(0.03)
        Path(result_file).write_text("TIMEOUT", encoding="utf-8")


def blast_udp(stop_file, *targets):
    """Continuously blast UDP packets to multiple host:port targets until stop_file exists (M2-02)."""
    parsed = []
    for t in targets:
        ip, port = t.rsplit(":", 1)
        parsed.append((ip, int(port)))
    dns_q = HEADER.pack(0x4242, 0x0100, 1, 0, 0, 0) + encode_question("exit.m2.test")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        while not Path(stop_file).exists():
            for ip, port in parsed:
                payload = dns_q if port == 53 else b"blast-m2\n"
                try:
                    sock.sendto(payload, (ip, port))
                except OSError:
                    pass
            time.sleep(0.015)


def main():
    if (
        os.readlink("/proc/1/ns/net") != os.environ.get("SURGE_M2_NETNS")
        or os.readlink("/proc/self/ns/net") == os.environ.get("SURGE_M2_NETNS")
    ):
        raise SystemExit("M2 lab workers require the isolated launcher")
    mode, *args = sys.argv[1:]
    if mode == "serve":
        serve(args[0], args[1], args[2] if len(args) > 2 else None)
    elif mode in ("probe", "send"):
        proto = args[0]
        addr = args[1]
        port_ov = args[2] if len(args) > 2 and args[2] != "-" else None
        domain = args[3] if len(args) > 3 else "exit.m2.test"
        try:
            print(probe(proto, addr, port_override=port_ov, domain=domain, send_only=(mode == "send")))
        except OSError as exc:
            if mode == "probe" and (
                isinstance(exc, TimeoutError)
                or exc.errno
                in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ECONNREFUSED, errno.ECONNRESET)
            ):
                print(f"{type(exc).__name__}: {exc}")
                return 3
            print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
            return 1
        except ValueError as exc:
            if mode == "probe":
                print(f"ValueError: {exc}")
                return 3
            return 1
    elif mode == "hold_tcp":
        hold_tcp_conn(*args)
    elif mode == "hold_udp":
        hold_udp_same_5tuple(*args)
    elif mode == "blast":
        blast_udp(*args)
    else:
        raise SystemExit(f"unknown fixture mode {mode}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
