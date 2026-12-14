"""IPv4 wire fixtures for the M1 Linux service lab.

Export SURGE_M1_PARENT_NS before unshare as the whitespace-separated readlink
values of /proc/self/ns/{net,pid,mnt} in that order. Use a private net, PID and
mount namespace with a fresh /proc. Put the service and probes at CLIENT_IP/30
and run `python3 -B fixtures.py WORKDIR` in a private peer netns reached over a
veth at RELAY_IP/30. Assign all TARGETS as peer-local /32 addresses. The service
netns may use the peer as its IPv4 default gateway for interface detection. In
the peer, keep only the veth and loopback, with no default route, and set
net.ipv4.ip_forward=0 in that peer namespace.

Use a fresh shared WORKDIR and wait for `ready`. In the service netns call
verify(workdir, target, mode) with target direct/relay/reject and mode
http/socks5/raw. Raw opens an ordinary socket for TUN or baseline checks.
Set expected="direct" for pre-TUN and post-TUN baseline checks on any target.
Supply proxy_port if the service overrides the declared loopback port.
Run cases serially. verify returns the reply and the relevant wire observations.
For REJECT, also verify DIRECT and relay in the same mode and check TUN routing
when using raw mode. The before/after reachability controls bypass the service.
"""

import argparse
import http.client
import json
import os
import re
import select
import signal
import socket
import socketserver
import threading
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler
from pathlib import Path


CONFIG = Path(__file__).with_name("fixtures") / "routing.conf"
CLIENT_IP = "192.0.2.1"
RELAY_IP = "192.0.2.2"
TARGETS = {"direct": "198.51.100.11", "relay": "198.51.100.12", "reject": "198.51.100.13"}
HTTP_PORT = 6152
SOCKS_PORT = 6153
ORIGIN_PORT = 47180
RELAY_PORT = 47181
UDP_PORT = 47182
TIMEOUT = 2
PROBE_PATH = re.compile(r"/probe/([0-9a-f]{32})")
UDP_PROBE = re.compile(rb"udp:([0-9a-f]{32})")


def require_isolation():
    kinds = ("net", "pid", "mnt")
    parent = os.environ.get("SURGE_M1_PARENT_NS", "").split()
    if len(parent) != len(kinds) or any(
        not re.fullmatch(rf"{kind}:\[\d+\]", previous)
        or os.readlink(f"/proc/self/ns/{kind}") == previous
        for kind, previous in zip(kinds, parent)
    ) or os.readlink("/proc/1/ns/pid") != os.readlink("/proc/self/ns/pid"):
        raise RuntimeError("M1 fixtures require private net, PID and mount namespaces with a fresh /proc")


def read_exact(stream, length):
    data = stream.read(length)
    if len(data) != length:
        raise EOFError("truncated SOCKS5 message")
    return data


class Listener(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, handler, journal):
        self.journal = journal
        super().__init__(address, handler)

    def record(self, event, peer, **fields):
        entry = {"event": event, "listener": self.server_address[0], "peer": peer[0], **fields}
        self.journal.write((json.dumps(entry) + "\n").encode())

    def get_request(self):
        connection, peer = super().get_request()
        self.record("accept", peer)
        return connection, peer


class Origin(BaseHTTPRequestHandler):
    timeout = TIMEOUT

    def do_GET(self):
        match = PROBE_PATH.fullmatch(self.path)
        if not match:
            self.send_error(404)
            return
        token = match[1]
        self.server.record("request", self.client_address, token=token)
        body = json.dumps({"target": self.server.server_address[0], "peer": self.client_address[0],
                           "token": token}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class Relay(socketserver.StreamRequestHandler):
    timeout = TIMEOUT

    def reply(self, code):
        self.wfile.write(bytes((5, code, 0, 1)) + bytes(6))

    def handle(self):
        try:
            version, size = read_exact(self.rfile, 2)
            if version != 5 or 0 not in read_exact(self.rfile, size):
                self.wfile.write(b"\x05\xff")
                return
            self.wfile.write(b"\x05\x00")
            if read_exact(self.rfile, 4) != b"\x05\x01\x00\x01":
                self.reply(8)
                return
            target = socket.inet_ntoa(read_exact(self.rfile, 4))
            port = int.from_bytes(read_exact(self.rfile, 2), "big")
            self.server.record("connect", self.client_address, target=target, port=port)
            if target not in TARGETS.values() or port != ORIGIN_PORT:
                self.reply(2)
                return
            try:
                upstream = socket.create_connection((target, port), TIMEOUT, (RELAY_IP, 0))
            except OSError:
                self.reply(5)
                return
            with upstream:
                self.reply(0)
                peers = {self.connection: upstream, upstream: self.connection}
                while peers:
                    readable, _, _ = select.select(list(peers), [], [], TIMEOUT)
                    if not readable:
                        return
                    for source in readable:
                        destination = peers[source]
                        data = source.recv(65536)
                        if data:
                            destination.sendall(data)
                        else:
                            destination.shutdown(socket.SHUT_WR)
                            del peers[source]
        except (EOFError, OSError):
            return


class UdpListener(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, handler, journal):
        self.journal = journal
        super().__init__(address, handler)

    def record(self, event, peer, **fields):
        entry = {"event": event, "listener": self.server_address[0], "peer": peer[0], **fields}
        self.journal.write((json.dumps(entry) + "\n").encode())


class UdpOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        payload, sock = self.request
        match = UDP_PROBE.fullmatch(payload.strip())
        if not match:
            return
        token = match[1].decode("ascii")
        self.server.record("udp_request", self.client_address, token=token)
        body = json.dumps({
            "target": self.server.server_address[0],
            "peer": self.client_address[0],
            "token": token,
        }).encode()
        sock.sendto(body, self.client_address)


def serve(workdir):
    require_isolation()
    workdir = Path(workdir)
    with ExitStack() as stack:
        journal = stack.enter_context((workdir / "events.jsonl").open("xb", buffering=0))
        listeners = [(ip, ORIGIN_PORT, Origin) for ip in TARGETS.values()]
        listeners.append((RELAY_IP, RELAY_PORT, Relay))
        for ip, port, handler in listeners:
            server = stack.enter_context(Listener((ip, port), handler, journal))
            threading.Thread(target=server.serve_forever, daemon=True).start()
        for ip in TARGETS.values():
            udp_server = stack.enter_context(UdpListener((ip, UDP_PORT), UdpOrigin, journal))
            threading.Thread(target=udp_server.serve_forever, daemon=True).start()
        (workdir / "ready").touch(exist_ok=False)
        signal.pause()


def socks_connect(sock, destination):
    with sock.makefile("rb") as stream:
        sock.sendall(b"\x05\x01\x00")
        if read_exact(stream, 2) != b"\x05\x00":
            raise ValueError("SOCKS5 proxy did not accept no-auth greeting")
        try:
            sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(destination)
                         + ORIGIN_PORT.to_bytes(2, "big"))
            version, code, reserved, address_type = read_exact(stream, 4)
        except (EOFError, ConnectionResetError, BrokenPipeError, TimeoutError) as exc:
            return type(exc).__name__
        if (version, reserved) != (5, 0) or code > 8 or address_type not in (1, 3, 4):
            raise ValueError("invalid SOCKS5 CONNECT reply")
        length = read_exact(stream, 1)[0] if address_type == 3 else {1: 4, 4: 16}[address_type]
        read_exact(stream, length + 2)
        return f"SOCKS5 {code}" if code else None


def probe(target, mode, *, proxy_port=None):
    """Return a nonce-correlated origin response or a wire-level failure."""
    require_isolation()
    ip = TARGETS[target]
    address = {
        "raw": (ip, ORIGIN_PORT), "http": ("127.0.0.1", HTTP_PORT),
        "socks5": ("127.0.0.1", SOCKS_PORT), "control": (RELAY_IP, RELAY_PORT),
    }[mode]
    if mode in ("http", "socks5") and proxy_port is not None:
        address = (address[0], proxy_port)
    token = os.urandom(16).hex()
    try:
        conn = socket.create_connection(address, TIMEOUT)
    except (ConnectionRefusedError, ConnectionResetError, TimeoutError) as exc:
        if mode != "raw":
            raise
        return {"token": token, "failure": type(exc).__name__}

    with conn:
        if mode in ("socks5", "control"):
            failure = socks_connect(conn, ip)
            if failure:
                return {"token": token, "failure": failure}
        authority = f"{ip}:{ORIGIN_PORT}"
        path = f"/probe/{token}"
        request_target = f"http://{authority}{path}" if mode == "http" else path
        try:
            conn.sendall(f"GET {request_target} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n".encode())
            with http.client.HTTPResponse(conn) as response:
                response.begin()
                if response.status != 200:
                    return {"token": token, "status": response.status}
                body = json.loads(response.read(1024))
        except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError, TimeoutError) as exc:
            return {"token": token, "failure": type(exc).__name__}
        return {"token": token, "status": 200, "body": body}


def read_events(workdir):
    return [json.loads(line) for line in (Path(workdir) / "events.jsonl").read_bytes().splitlines()]


def verify(workdir, target, mode, *, expected=None, proxy_port=None):
    """Check response and exact endpoint/relay evidence for a single route."""
    expected = target if expected is None else expected
    if expected not in TARGETS:
        raise ValueError(f"unknown expected route: {expected}")
    if expected == "reject":
        before = verify(workdir, target, "control", expected="relay")
    offset = len(read_events(workdir))
    result = probe(target, mode, proxy_port=proxy_port)
    if expected == "reject":
        # Give the peer's accept loop a chance to record a leaked connection.
        time.sleep(0.15)
        after = verify(workdir, target, "control", expected="relay")
        events = read_events(workdir)[offset:]
        failed = "failure" in result or result.get("status") in (403, 502, 503)
        if events != after["events"] or not failed:
            raise AssertionError(f"expected reject, got {result}; observations: {events}")
        return {"reply": result, "events": [], "controls": [before, after]}

    events = read_events(workdir)[offset:]
    ip = TARGETS[target]
    peer = RELAY_IP if expected == "relay" else CLIENT_IP
    token = result["token"]
    body = {"target": ip, "peer": peer, "token": token}
    want = [{"event": "accept", "listener": ip, "peer": peer},
            {"event": "request", "listener": ip, "peer": peer, "token": token}]
    if expected == "relay":
        want[:0] = [{"event": "accept", "listener": RELAY_IP, "peer": CLIENT_IP},
                    {"event": "connect", "listener": RELAY_IP, "peer": CLIENT_IP,
                     "target": ip, "port": ORIGIN_PORT}]
    if result.get("status") != 200 or result.get("body") != body or events != want:
        raise AssertionError(f"expected {expected} to {ip}, got {result}; observations: {events}")
    return {"reply": result, "events": events}


def verify_udp(workdir, target, *, expected=None):
    """Verify raw IPv4 UDP delivery or rejection through the private peer."""
    require_isolation()
    expected = target if expected is None else expected
    if expected not in ("direct", "reject"):
        raise ValueError(f"unsupported expected UDP outcome: {expected}")
    ip = TARGETS[target]
    token = os.urandom(16).hex()
    offset = len(read_events(workdir))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.4 if expected == "reject" else TIMEOUT)
        sock.sendto(f"udp:{token}".encode("ascii"), (ip, UDP_PORT))
        if expected == "reject":
            try:
                data, _peer = sock.recvfrom(1024)
            except (TimeoutError, ConnectionRefusedError, OSError):
                data = None
            time.sleep(0.15)
            events = read_events(workdir)[offset:]
            if data is not None or events:
                raise AssertionError(
                    f"expected UDP reject to {ip}, got reply={data!r}; observations: {events}"
                )
            return {"reply": None, "events": []}
        data, _peer = sock.recvfrom(1024)
    body = json.loads(data.decode("utf-8"))
    want_body = {"target": ip, "peer": CLIENT_IP, "token": token}
    events = read_events(workdir)[offset:]
    want_events = [{"event": "udp_request", "listener": ip, "peer": CLIENT_IP, "token": token}]
    if body != want_body or events != want_events:
        raise AssertionError(
            f"expected UDP direct to {ip}, got {body}; observations: {events}"
        )
    return {"reply": body, "events": events}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workdir", type=Path)
    serve(parser.parse_args().workdir)
