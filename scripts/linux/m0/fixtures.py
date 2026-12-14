"""Local wire fixtures for gateway_lab.py. Every address belongs to the lab."""

import errno
import http.client
import os
import signal
import socket
import socketserver
import struct
import sys
import threading
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler
from pathlib import Path


LAN_ROUTER = "192.0.2.1"
GATEWAY = "192.0.2.2"
MANAGED = "192.0.2.3"
UNMANAGED = "192.0.2.4"
UPLINK = "198.18.0.0/24"
UPLINK_ROUTER = "198.18.0.1"
PRIMARY = "198.18.0.2"
SOCKS = "198.18.0.3"
BACKUP = "198.18.0.4"
STUB = "127.0.0.53"
ROUTER6 = "2001:db8:1::1"
MANAGED6 = "2001:db8:1::3"
UPLINK_ROUTER6 = "2001:db8:2::1"
UPSTREAM6 = "2001:db8:2::2"
ECHO_PORT = 8081
MANAGEMENT_PORT = 8080
SOCKS_PORT = 1080
PROBE_TIMEOUT = 0.65
QUESTION = b"\x04exit\x02m0\x04test\x00\x00\x01\x00\x01"
HEADER = struct.Struct("!6H")
A_RECORD = struct.Struct("!HHHIH4s")


def read_exact(stream, length):
    data = stream.read(length)
    if len(data) != length:
        raise ValueError("truncated TCP message")
    return data


def dns_answer(query, source, server):
    ident, flags, qd, an, ns, ar = HEADER.unpack_from(query)
    if (flags, qd, an, ns, ar, query[HEADER.size:]) != (0x0100, 1, 0, 0, 0, QUESTION):
        raise ValueError("unexpected DNS question")
    records = [A_RECORD.pack(0xC00C, 1, 1, 0, 4, socket.inet_aton(ip)) for ip in (source, server)]
    return HEADER.pack(ident, 0x8180, 1, 2, 0, 0) + QUESTION + b"".join(records)


class TCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class TCP6(TCP):
    address_family = socket.AF_INET6


class UDP(socketserver.ThreadingUDPServer):
    daemon_threads = True


class EchoTCP(socketserver.StreamRequestHandler):
    timeout = 2

    def handle(self):
        token = self.rfile.readline(64)
        self.wfile.write(self.client_address[0].encode() + b" " + token)


class EchoUDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(self.client_address[0].encode() + b" " + data, self.client_address)


class DNSTCP(socketserver.StreamRequestHandler):
    timeout = 2

    def handle(self):
        length = int.from_bytes(read_exact(self.rfile, 2), "big")
        answer = dns_answer(read_exact(self.rfile, length), self.client_address[0], self.server.server_address[0])
        self.wfile.write(len(answer).to_bytes(2, "big") + answer)


class DNSUDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        answer = dns_answer(data, self.client_address[0], self.server.server_address[0])
        sock.sendto(answer, self.client_address)


class Management(BaseHTTPRequestHandler):
    timeout = 2

    def do_GET(self):
        body = b"m0-management"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def serve(role, ready_file):
    if role == "upstream":
        listeners = [(TCP, PRIMARY, ECHO_PORT, EchoTCP), (UDP, PRIMARY, ECHO_PORT, EchoUDP),
                     (TCP6, UPSTREAM6, ECHO_PORT, EchoTCP)]
        resolvers = [PRIMARY, BACKUP]
    else:
        listeners = [(TCP, GATEWAY, MANAGEMENT_PORT, Management)]
        resolvers = [STUB]
    for address in resolvers:
        listeners.extend([(TCP, address, 53, DNSTCP), (UDP, address, 53, DNSUDP)])
    with ExitStack() as stack:
        for server_type, address, port, handler in listeners:
            server = stack.enter_context(server_type((address, port), handler))
            threading.Thread(target=server.serve_forever, daemon=True).start()
        Path(ready_file).touch()
        signal.pause()


def probe(protocol, address, send_only=False):
    if protocol == "http":
        connection = http.client.HTTPConnection(address, MANAGEMENT_PORT, timeout=PROBE_TIMEOUT)
        try:
            connection.request("GET", "/health")
            response = connection.getresponse()
            body = response.read()
            if response.status != 200 or body != b"m0-management":
                raise ValueError("unexpected management response")
            return body.decode()
        finally:
            connection.close()

    dns = protocol.startswith("dns-")
    udp = protocol.endswith("udp")
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    token = os.urandom(8).hex().encode() + b"\n"
    ident = int.from_bytes(os.urandom(2), "big")
    payload = HEADER.pack(ident, 0x0100, 1, 0, 0, 0) + QUESTION if dns else token
    with socket.socket(family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as sock:
        sock.settimeout(PROBE_TIMEOUT)
        sock.connect((address, 53 if dns else ECHO_PORT))
        if udp:
            if sock.send(payload) != len(payload):
                raise ValueError("incomplete UDP send")
            if send_only:
                return "sent"
            response = sock.recv(512)
        else:
            sock.sendall(len(payload).to_bytes(2, "big") + payload if dns else payload)
            with sock.makefile("rb") as stream:
                response = read_exact(stream, int.from_bytes(read_exact(stream, 2), "big")) if dns else stream.readline(128)

    if dns:
        record_offset = HEADER.size + len(QUESTION)
        expected_length = record_offset + 2 * A_RECORD.size
        if len(response) != expected_length or response[:record_offset] != (
            HEADER.pack(ident, 0x8180, 1, 2, 0, 0) + QUESTION
        ):
            raise ValueError("unexpected DNS header or question")
        addresses = []
        for offset in (record_offset, record_offset + A_RECORD.size):
            *record, ip = A_RECORD.unpack_from(response, offset)
            if record != [0xC00C, 1, 1, 0, 4]:
                raise ValueError("unexpected DNS A record")
            addresses.append(socket.inet_ntoa(ip))
        return " ".join(addresses)

    source, _, returned = response.partition(b" ")
    if returned != token:
        raise ValueError("echo token mismatch")
    return source.decode()


def main():
    # Workers inherit the PID namespace's fresh /proc mount and enter a child netns.
    if (os.readlink("/proc/1/ns/net") != os.environ.get("SURGE_M0_NETNS")
            or os.readlink("/proc/self/ns/net") == os.environ.get("SURGE_M0_NETNS")):
        raise SystemExit("lab workers require the isolated launcher")
    mode, *args = sys.argv[1:]
    if mode == "serve":
        serve(*args)
    elif mode in ("probe", "send"):
        if mode == "send" and args[0] not in ("udp", "dns-udp"):
            raise SystemExit("send requires a UDP probe")
        try:
            print(probe(*args, send_only=mode == "send"))
        except OSError as exc:
            if mode == "probe" and (isinstance(exc, TimeoutError) or (
                args[0] != "http" and exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH)
            )):
                print(f"{type(exc).__name__}: {exc}")
                return 3
            print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
            return 1
    else:
        raise SystemExit(f"unknown fixture mode {mode}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
